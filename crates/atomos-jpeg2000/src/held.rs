// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Lists whose memory is reserved from the budget before they grow, and
//! the work units a decode spends as it computes.
//!
//! Every list whose length the codestream decides is a [`Held`]: its
//! capacity is reserved before the list takes it, and given back when the
//! list is dropped, so that what the budget holds is what the decode holds.
//! A size is reckoned with checked arithmetic; a size past what a `u64`
//! counts is a refusal, as a size past the budget is.
//!
//! The work: one unit per 1,024 samples a pass computes, and at least one
//! per row, per code-block, per packet, per tile-part and per tile, spent
//! before the work it pays for ([`spend`], [`spend_rows`]).
//!
//! It is the budget every decode draws on (decision 0254, REQ-PDF-17 and
//! REQ-PDF-18), and replaces hayro-jpeg2000's `cancel` module.

use std::ops::{Deref, DerefMut};

use atomos_budget::{Budget, Exhausted, Reservation, Resource};

use crate::Error;

/// The samples one work unit pays for.
pub(crate) const SAMPLES_PER_UNIT: u64 = 1_024;

/// The capacity a growing list starts with.
const FIRST_ROOM: usize = 16;

/// A refusal of `budget` for a size that no `u64` counts.
pub(crate) fn beyond(budget: &Budget) -> Error {
    Error::from(Exhausted {
        resource: Resource::Bytes,
        asked: u64::MAX,
        available: budget.available(Resource::Bytes),
    })
}

/// The bytes of `count` items of `size` bytes each, or the refusal of
/// `budget` where no `u64` counts them.
pub(crate) fn bytes_of(budget: &Budget, count: u64, size: usize) -> Result<u64, Error> {
    u64::try_from(size)
        .ok()
        .and_then(|size| count.checked_mul(size))
        .ok_or_else(|| beyond(budget))
}

/// `count` as a `u64`; a `usize` fits on every target atomos builds for.
pub(crate) fn wide(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// Spends the work of `samples` samples: one unit per 1,024, at least one.
///
/// # Errors
///
/// [`Error::Stopped`] when the budget refuses the work or the request is
/// stale.
pub(crate) fn spend(budget: &Budget, samples: u64) -> Result<(), Error> {
    budget.spend((samples / SAMPLES_PER_UNIT).max(1))?;
    Ok(())
}

/// Spends the work of `rows` rows of `width` samples: one unit per 1,024
/// samples of a row, at least one a row.
///
/// # Errors
///
/// [`Error::Stopped`] as [`spend`] stops.
pub(crate) fn spend_rows(budget: &Budget, width: u64, rows: u64) -> Result<(), Error> {
    let per_row = (width / SAMPLES_PER_UNIT).max(1);
    budget.spend(per_row.saturating_mul(rows))?;
    Ok(())
}

/// A list whose capacity is reserved from a budget before it grows.
#[derive(Debug)]
pub(crate) struct Held<T> {
    items: Vec<T>,
    reservation: Reservation,
}

impl<T> Held<T> {
    /// An empty list drawing on `budget`.
    pub(crate) fn new(budget: &Budget) -> Self {
        Self {
            items: Vec::new(),
            reservation: budget.nothing(),
        }
    }

    /// Makes room for `more` items beyond the length, reserving the
    /// capacity it adds first.
    ///
    /// # Errors
    ///
    /// [`Error::Stopped`] when the budget refuses; the list is as it was.
    pub(crate) fn make_room(&mut self, budget: &Budget, more: usize) -> Result<(), Error> {
        let needed = self
            .items
            .len()
            .checked_add(more)
            .ok_or_else(|| beyond(budget))?;
        let Some(added) = needed.checked_sub(self.items.capacity()) else {
            return Ok(());
        };
        if added == 0 {
            return Ok(());
        }
        self.reservation
            .grow(bytes_of(budget, wide(added), size_of::<T>())?)?;
        self.items.reserve_exact(needed - self.items.len());
        Ok(())
    }

    /// Appends `item`, doubling the capacity first where it is full.
    ///
    /// # Errors
    ///
    /// [`Error::Stopped`] when the budget refuses the larger capacity.
    pub(crate) fn push(&mut self, budget: &Budget, item: T) -> Result<(), Error> {
        if self.items.len() == self.items.capacity() {
            self.make_room(budget, self.items.capacity().max(FIRST_ROOM))?;
        }
        self.items.push(item);
        Ok(())
    }

    /// Removes every item, keeping the capacity and its reservation.
    pub(crate) fn clear(&mut self) {
        self.items.clear();
    }

    /// Shortens the list to `length` items, keeping the capacity.
    pub(crate) fn truncate(&mut self, length: usize) {
        self.items.truncate(length);
    }

    /// The list, its capacity and the reservation that holds it.
    pub(crate) fn into_parts(self) -> (Vec<T>, Reservation) {
        (self.items, self.reservation)
    }
}

impl<T: Clone> Held<T> {
    /// Sets the length to `length`, filling new items with `value`, after
    /// reserving the capacity it adds.
    ///
    /// # Errors
    ///
    /// [`Error::Stopped`] when the budget refuses; the list is as it was.
    pub(crate) fn resize(&mut self, budget: &Budget, length: usize, value: T) -> Result<(), Error> {
        self.make_room(budget, length.saturating_sub(self.items.len()))?;
        self.items.resize(length, value);
        Ok(())
    }

    /// A list of `length` copies of `value`, reserved first.
    ///
    /// # Errors
    ///
    /// [`Error::Stopped`] when the budget refuses.
    pub(crate) fn filled(budget: &Budget, length: usize, value: T) -> Result<Self, Error> {
        let mut list = Self::new(budget);
        list.resize(budget, length, value)?;
        Ok(list)
    }

    /// Appends the items of `more`, reserving the room first.
    ///
    /// # Errors
    ///
    /// [`Error::Stopped`] when the budget refuses.
    pub(crate) fn extend_from_slice(&mut self, budget: &Budget, more: &[T]) -> Result<(), Error> {
        self.make_room(budget, more.len())?;
        self.items.extend_from_slice(more);
        Ok(())
    }
}

impl<T> Deref for Held<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.items
    }
}

impl<T> DerefMut for Held<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.items
    }
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits, Resource, Stop};

    use super::{Held, bytes_of, spend_rows};
    use crate::Error;

    /// Verifies: REQ-PDF-17. Technique: boundary. Oracle: invariant.
    /// (The bytes held are the list's capacity in bytes, and the budget is
    /// back to 0 when the list is dropped.)
    #[test]
    fn a_held_list_holds_its_capacity_and_gives_it_back() {
        let budget = Budget::new(Limits {
            bytes: 64,
            work: u64::MAX,
        });
        let mut list: Held<u32> = Held::new(&budget);
        list.resize(&budget, 16, 7).expect("16 items fit");
        assert_eq!(budget.drawn(Resource::Bytes), 64);
        assert!(matches!(
            list.push(&budget, 1),
            Err(Error::Stopped(Stop::Exhausted(_)))
        ));
        assert_eq!(list.len(), 16);
        list.clear();
        list.push(&budget, 1).expect("the capacity is kept");
        drop(list);
        assert_eq!(budget.drawn(Resource::Bytes), 0);
    }

    /// Verifies: REQ-PDF-17. Technique: boundary. Oracle: specification.
    /// (A size past `u64::MAX` is a refusal, not a wrap.)
    #[test]
    fn a_size_past_what_a_u64_counts_is_refused() {
        let budget = Budget::new(Limits::UNLIMITED);
        assert!(matches!(
            bytes_of(&budget, u64::MAX, 2),
            Err(Error::Stopped(Stop::Exhausted(exhausted))) if exhausted.asked == u64::MAX
        ));
        let mut list: Held<u64> = Held::new(&budget);
        assert!(list.make_room(&budget, usize::MAX).is_err());
        list.push(&budget, 1).expect("one item fits");
        assert!(list.make_room(&budget, usize::MAX).is_err());
    }

    /// Verifies: REQ-PDF-18. Technique: boundary. Oracle: specification.
    /// (One unit per 1,024 samples of a row, at least one a row.)
    #[test]
    fn rows_spend_a_unit_per_1024_samples_and_one_at_least() {
        let budget = Budget::new(Limits::UNLIMITED);
        spend_rows(&budget, 1, 3).expect("unlimited");
        assert_eq!(budget.drawn(Resource::Work), 3);
        spend_rows(&budget, 2_048, 2).expect("unlimited");
        assert_eq!(budget.drawn(Resource::Work), 7);
    }
}

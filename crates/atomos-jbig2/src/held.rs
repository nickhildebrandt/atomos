// SPDX-License-Identifier: Apache-2.0
//
// atomos's own: the lists of a decode held to its budget, in place of
// hayro-jbig2's `memory.rs`, whose `MemoryBudget` counted bytes beside the
// allocations and whose limit of 1 GiB the budget replaces.

//! Lists whose memory is reserved from the decode's budget before they
//! are allocated or grow (REQ-PDF-17).
//!
//! A JBIG2 stream states how many segments it has, how many symbols a
//! dictionary holds, how many patterns, how many symbol codes: each of
//! these lists holds the bytes it takes, so that a refusal comes before
//! the allocation and the bytes go back when the list is dropped.

use std::ops::{Deref, DerefMut};

use atomos_budget::{Budget, Exhausted, Reservation};

/// The capacity a growing list starts with.
const FIRST_ROOM: usize = 16;

/// A list whose capacity is reserved before it is allocated.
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

    /// An empty list with room for `capacity` items, reserved first.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses the room.
    pub(crate) fn with_capacity(budget: &Budget, capacity: usize) -> Result<Self, Exhausted> {
        let reservation = budget.reserve(bytes::<T>(capacity))?;
        Ok(Self {
            items: Vec::with_capacity(capacity),
            reservation,
        })
    }

    /// `len` copies of `value`, their bytes reserved first.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses them.
    pub(crate) fn filled(budget: &Budget, len: usize, value: T) -> Result<Self, Exhausted>
    where
        T: Clone,
    {
        let reservation = budget.reserve(bytes::<T>(len))?;
        Ok(Self {
            items: vec![value; len],
            reservation,
        })
    }

    /// A copy of the list, its bytes reserved first.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses them.
    pub(crate) fn copied(&self, budget: &Budget) -> Result<Self, Exhausted>
    where
        T: Clone,
    {
        let reservation = budget.reserve(bytes::<T>(self.items.len()))?;
        Ok(Self {
            items: self.items.clone(),
            reservation,
        })
    }

    /// Appends `item`, doubling the capacity first where it is full.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses the larger capacity; the list
    /// is left as it was.
    pub(crate) fn push(&mut self, item: T) -> Result<(), Exhausted> {
        if self.items.len() == self.items.capacity() {
            let more = self.items.capacity().max(FIRST_ROOM);
            self.reservation.grow(bytes::<T>(more))?;
            self.items.reserve_exact(more);
        }
        self.items.push(item);
        Ok(())
    }

    /// Holds `more` bytes as well, for what the items own beyond
    /// themselves.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses them.
    pub(crate) fn hold(&mut self, more: u64) -> Result<(), Exhausted> {
        self.reservation.grow(more)
    }

    /// The items and the reservation that holds their bytes.
    pub(crate) fn into_parts(self) -> (Vec<T>, Reservation) {
        (self.items, self.reservation)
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

/// The bytes of `count` items of `T`.
pub(crate) fn bytes<T>(count: usize) -> u64 {
    u64::try_from(count)
        .unwrap_or(u64::MAX)
        .saturating_mul(u64::try_from(size_of::<T>()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits, Resource};

    use super::Held;

    /// Verifies: REQ-PDF-17. Technique: boundary. Oracle: specification.
    /// (A budget of exactly the first capacity, and one item past it: the
    /// bytes are reserved before the list grows, a refusal leaves the list
    /// as it was, and dropping it gives every byte back.)
    #[test]
    fn a_list_holds_its_capacity_and_refuses_past_its_budget() {
        let budget = Budget::new(Limits {
            bytes: 16 * 4,
            work: 0,
        });
        let mut list: Held<u32> = Held::new(&budget);
        for item in 0..16 {
            assert!(list.push(item).is_ok());
        }
        assert_eq!(budget.drawn(Resource::Bytes), 64);
        assert!(list.push(16).is_err());
        assert_eq!(list.len(), 16);
        assert!(list.hold(1).is_err());
        assert!(list.copied(&budget).is_err());
        drop(list);
        assert_eq!(budget.drawn(Resource::Bytes), 0);
        assert!(Held::<u32>::with_capacity(&budget, 17).is_err());
        assert!(Held::filled(&budget, 17, 0_u32).is_err());
        let filled = Held::filled(&budget, 16, 7_u32);
        assert_eq!(filled.map(|list| list.to_vec()), Ok(vec![7; 16]));
    }
}

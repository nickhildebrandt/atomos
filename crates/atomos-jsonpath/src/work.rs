// SPDX-License-Identifier: Apache-2.0

//! The work a select may do, counted as it is done.

atomos_error::error! {
    /// A select gave up: it would have done more than the work it was given.
    #[error(
        "the select would do more than {most} units of work, its bound (nodes visited and selected, \
         selectors applied, expressions evaluated, values and bytes compared, characters counted, \
         regexp instructions and steps, path steps and bytes)"
    )]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Exceeded {
        /// The bound the select was given, in units of work
        /// ([`MOST_WORK`](crate::MOST_WORK) says what a unit is).
        pub most: u64,
    }
}

/// The work left to a select.
#[derive(Debug)]
pub(crate) struct Work {
    /// The units still to be spent.
    left: u64,
    /// The bound the select was given.
    most: u64,
}

impl Work {
    /// Work of at most `most` units.
    pub(crate) fn new(most: u64) -> Self {
        Self { left: most, most }
    }

    /// Work no select can exhaust: what a regexp is matched with outside a
    /// select, its cost bounded by the text and its program instead.
    pub(crate) fn unbounded() -> Self {
        Self::new(u64::MAX)
    }

    /// `units` more spent, or [`Exceeded`] where fewer are left.
    pub(crate) fn spend(&mut self, units: u64) -> Result<(), Exceeded> {
        self.left = self
            .left
            .checked_sub(units)
            .ok_or(Exceeded { most: self.most })?;
        Ok(())
    }

    /// `units`, a count of things done, spent.
    pub(crate) fn spend_count(&mut self, units: usize) -> Result<(), Exceeded> {
        self.spend(u64::try_from(units).unwrap_or(u64::MAX))
    }
}

#[cfg(test)]
mod tests {
    use super::{Exceeded, Work};

    /// Boundary value of the work's bound: the last unit is spent, the one
    /// past it is refused with the bound, and a count beyond any bound is
    /// refused too.
    #[test]
    fn work_spends_to_its_bound_and_refuses_one_unit_past_it() {
        let mut work = Work::new(3);
        assert_eq!(work.spend(2), Ok(()));
        assert_eq!(work.spend_count(1), Ok(()));
        assert_eq!(work.spend(1), Err(Exceeded { most: 3 }));
        let mut unbounded = Work::unbounded();
        assert_eq!(unbounded.spend_count(usize::MAX), Ok(()));
        assert_eq!(
            Exceeded { most: 3 }.to_string(),
            "the select would do more than 3 units of work, its bound (nodes visited and \
             selected, selectors applied, expressions evaluated, values and bytes compared, \
             characters counted, regexp instructions and steps, path steps and bytes)"
        );
    }
}

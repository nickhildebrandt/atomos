// SPDX-License-Identifier: Apache-2.0

//! What a library's allocations hold, held to a bound (decision 0422
//! section 7.7): the account a binding's allocator hooks count through.
//!
//! A library that takes its memory through hooks of its caller's -- zlib's
//! `zalloc` and `zfree`, libbzip2's `bzalloc` and `bzfree` -- asks the
//! binding for each block. The binding's `raw` module takes the block from
//! the global allocator; what it may take is this account's to say, in
//! safe Rust: a block that would hold the account past its bound is
//! refused at the byte past, and the account remembers that it was the
//! bound that refused, so that the library's word for it -- "no memory" --
//! is told apart from memory the machine has not.
//!
//! An account is a stream's own and is read and written only within a
//! call on that stream, on one thread at a time: its counts are cells,
//! and it goes to another thread with its stream.

use std::cell::Cell;

/// What a library's allocations hold now, the most they held at once, and
/// the bound they are held to.
#[derive(Debug)]
pub struct Allocations {
    /// The most they may hold at once.
    limit: u64,
    /// What they hold now.
    held: Cell<u64>,
    /// The most they held at once.
    peak: Cell<u64>,
    /// Whether the bound refused one.
    bounded: Cell<bool>,
}

impl Allocations {
    /// An account of nothing held, bound to `limit` bytes.
    #[must_use]
    pub const fn new(limit: u64) -> Self {
        Self {
            limit,
            held: Cell::new(0),
            peak: Cell::new(0),
            bounded: Cell::new(false),
        }
    }

    /// `bytes` more, where the bound has room for them: whether it had.
    /// Where it had not, the account holds nothing more and remembers that
    /// its bound refused.
    pub fn take(&self, bytes: u64) -> bool {
        let Some(held) = self
            .held
            .get()
            .checked_add(bytes)
            .filter(|held| *held <= self.limit)
        else {
            self.bounded.set(true);
            return false;
        };
        self.held.set(held);
        self.peak.set(self.peak.get().max(held));
        true
    }

    /// `bytes` given back, which [`Allocations::take`] took.
    pub fn give(&self, bytes: u64) {
        self.held.set(self.held.get().saturating_sub(bytes));
    }

    /// The bound.
    #[must_use]
    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// What the allocations hold now.
    #[must_use]
    pub fn held(&self) -> u64 {
        self.held.get()
    }

    /// The most they held at once.
    #[must_use]
    pub fn peak(&self) -> u64 {
        self.peak.get()
    }

    /// Whether the bound refused an allocation.
    #[must_use]
    pub fn bounded(&self) -> bool {
        self.bounded.get()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::Allocations;

    /// Verifies: REQ-BINDING-6. Technique: boundary -- the bound met to the
    /// byte, the byte past it, a sum past `u64`'s largest. Oracle: the
    /// account's specification -- what is taken is held until given back,
    /// the most held at once is kept, and a block past the bound is refused
    /// and said to be the bound's.
    #[test]
    fn an_account_holds_what_it_took_until_given_back_and_refuses_the_byte_past() {
        let account = Allocations::new(100);
        assert!(account.take(60));
        assert!(account.take(40));
        assert_eq!(
            (account.held(), account.peak(), account.bounded()),
            (100, 100, false)
        );
        assert!(!account.take(1));
        assert_eq!((account.held(), account.bounded()), (100, true));
        account.give(60);
        assert!(account.take(0));
        assert_eq!(
            (account.held(), account.peak(), account.limit()),
            (40, 100, 100)
        );
        let unbound = Allocations::new(u64::MAX);
        assert!(unbound.take(u64::MAX));
        assert!(!unbound.take(1));
        unbound.give(u64::MAX);
        unbound.give(1);
        assert_eq!(unbound.held(), 0);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BINDING-6. Technique: property-based, any sequence
        /// of blocks taken and given back. Oracle: the account's
        /// specification -- it never holds more than its bound, its peak is
        /// the most it held, and a block is refused exactly where it would
        /// hold more.
        #[test]
        fn an_account_never_holds_more_than_its_bound(
            limit in 0_u64..1000,
            blocks in proptest::collection::vec((0_u64..300, any::<bool>()), 0..40),
        ) {
            let account = Allocations::new(limit);
            let (mut held, mut peak, mut taken) = (0_u64, 0_u64, Vec::new());
            for (bytes, give) in blocks {
                if give && let Some(back) = taken.pop() {
                    account.give(back);
                    held -= back;
                    continue;
                }
                let room = held + bytes <= limit;
                prop_assert_eq!(account.take(bytes), room);
                if room {
                    held += bytes;
                    peak = peak.max(held);
                    taken.push(bytes);
                }
                prop_assert_eq!((account.held(), account.peak()), (held, peak));
                prop_assert!(account.held() <= limit);
            }
        }
    }
}

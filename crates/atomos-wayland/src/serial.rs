// SPDX-License-Identifier: Apache-2.0
//
// From Smithay (commit c1328901) by Victor Berger, Victoria Brekenfeld and
// the Smithay contributors, under the MIT licence, whose notice is in this
// crate's ATTRIBUTION.md; changed for atomos as decision 0112 records.

//! Serials: the numbers a compositor puts on its events (a configure, a
//! ping) so that a client's answer names the event it answers. They wrap
//! round, so they are compared by the shorter way round the circle.

use std::sync::atomic::{AtomicU32, Ordering};

/// A serial, compared so that one just after the wrap counts as newer than
/// one just before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Serial(u32);

impl PartialOrd for Serial {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        let distance = self.0.abs_diff(other.0);
        if distance < u32::MAX / 2 {
            self.0.partial_cmp(&other.0)
        } else {
            // The counter wrapped between them: the smaller number is newer.
            other.0.partial_cmp(&self.0)
        }
    }
}

impl From<u32> for Serial {
    fn from(number: u32) -> Self {
        Self(number)
    }
}

impl From<Serial> for u32 {
    fn from(serial: Serial) -> Self {
        serial.0
    }
}

impl Serial {
    /// Whether this serial was handed out no earlier than `other`.
    #[must_use]
    pub fn is_no_older_than(self, other: Self) -> bool {
        other <= self
    }
}

/// Where serials come from: one counter, so that no two events of the
/// compositor share one. It starts at one and skips nought when it wraps.
#[derive(Debug)]
pub struct SerialCounter {
    next: AtomicU32,
}

impl Default for SerialCounter {
    fn default() -> Self {
        Self::new()
    }
}

impl SerialCounter {
    /// A counter whose first serial is 1.
    #[must_use]
    pub const fn new() -> Self {
        Self::starting_at(1)
    }

    /// A counter whose next serial is `first`: where a test begins near the
    /// wrap.
    #[must_use]
    pub const fn starting_at(first: u32) -> Self {
        Self {
            next: AtomicU32::new(first),
        }
    }

    /// The next serial.
    pub fn next_serial(&self) -> Serial {
        // Nought is never handed out: a client may take it for "none".
        // Ordering: AcqRel, Acquire -- a counter whose own value is all that is read; no
        // other data is published through it, so these orderings are more than it needs.
        let _ = self
            .next
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire);
        Serial(self.next.fetch_add(1, Ordering::AcqRel))
    }

    /// The serial last handed out; nought before the first.
    #[must_use]
    pub fn latest(&self) -> Serial {
        // Ordering: Acquire -- pairs with the AcqRel increment in `next_serial`; only the
        // counter's own value is read, no other data is published through it.
        Serial(self.next.load(Ordering::Acquire).wrapping_sub(1))
    }
}

#[cfg(test)]
mod tests {
    use super::{Serial, SerialCounter};

    #[test]
    fn consecutive_serials_grow() {
        let counter = SerialCounter::starting_at(0);
        assert_eq!(u32::from(counter.latest()), u32::MAX);
        let first = counter.next_serial();
        assert_eq!(u32::from(first), 1);
        for _ in 0..147 {
            let _ = counter.next_serial();
        }
        let later = counter.next_serial();
        assert!(first < later);
        assert_eq!(counter.latest(), later);
        assert!(later.is_no_older_than(first));
        assert!(later.is_no_older_than(later));
        assert!(!first.is_no_older_than(later));
        assert_eq!(SerialCounter::default().next_serial(), Serial::from(1));
    }

    #[test]
    fn a_serial_after_the_wrap_is_newer_and_nought_is_skipped() {
        let counter = SerialCounter::starting_at(u32::MAX);
        let before = counter.next_serial();
        let after = counter.next_serial();
        assert_eq!(u32::from(before), u32::MAX);
        assert_eq!(u32::from(after), 1);
        assert!(before < after);
        assert!(after > before);
    }

    mod properties {
        //! A serial handed out after another, less than half the circle
        //! later, is newer -- across the wrap too.

        use proptest::prelude::*;

        use crate::serial::Serial;

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            #[test]
            fn a_later_serial_is_newer_wherever_the_counter_stands(
                first in any::<u32>(),
                later_by in 1..u32::MAX / 2,
            ) {
                let older = Serial::from(first);
                let newer = Serial::from(first.wrapping_add(later_by));
                prop_assert!(older < newer);
                prop_assert!(newer > older);
                prop_assert!(newer.is_no_older_than(older));
                prop_assert!(!older.is_no_older_than(newer));
                prop_assert!(older.is_no_older_than(older));
            }
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Whether a process told its service manager that it stops
//! (`sd_notify(3)`'s `STOPPING=1`). The process's journal follows it
//! (decision 0256 §1, "The last entries of a program that ends"): an entry
//! without fields of its own goes by journald's native protocol until the
//! process tells it stops, and by its stream from then on.
//!
//! The reason is journald's, read in its source (systemd 257.13,
//! `journald-context.c:276-293` and `:552-590`, `journald-native.c:364`):
//! it learns a datagram's unit from its sender's `/proc` as it takes the
//! datagram, and keeps what it learned of a living sender for at most five
//! seconds; a sender that ended before then leaves the entry under no unit.
//! A stream's unit is named in its header as systemd opens it, and taken
//! where the writer has ended. A process that stops may end at once after
//! its last line; before it stops, its entries keep the fields the native
//! protocol alone carries -- `CODE_FILE`, `CODE_LINE` -- all its life,
//! whether it ever tells `READY=1` or not. A main that ends on an error
//! says its last line through [`crate::notify::last_words`], which tells
//! the stop first; a panic's message goes to standard error, the stream,
//! by Rust's own hook.
//!
//! The stop is for good: nothing told after `STOPPING=1` takes it back, as
//! systemd's own reading of the words has it (`STOPPING=` wins over the
//! others, `service.c:4694` of 257.13).

use std::sync::atomic::{AtomicBool, Ordering};

/// Whether a process told its service manager that it stops.
#[derive(Debug)]
pub(crate) struct Life(AtomicBool);

impl Life {
    /// A life that has told nothing yet.
    pub(crate) const fn starting() -> Self {
        Self(AtomicBool::new(false))
    }

    /// `state` told: the lines of one notification, each `NAME=value`.
    /// `STOPPING=1` makes the process stop; every other line leaves the
    /// life as it is.
    pub(crate) fn told(&self, state: &str) {
        if state.lines().any(|line| line == "STOPPING=1") {
            // Ordering: Release -- pairs with the Acquire of `stopping`: a
            // thread that sees the stop sees what was done before it was told.
            self.0.store(true, Ordering::Release);
        }
    }

    /// Whether the process told it stops.
    pub(crate) fn stopping(&self) -> bool {
        // Ordering: Acquire -- pairs with the Release of `told`: the flag
        // publishes nothing else, and a line said after reading it follows it.
        self.0.load(Ordering::Acquire)
    }
}

/// The life of this process, which every notification it sends tells
/// ([`crate::notify::notify_with`]) and its journal follows.
pub(crate) static PROCESS: Life = Life::starting();

#[cfg(test)]
mod tests {
    use super::Life;

    /// Specification: `sd_notify(3)`'s `STOPPING=1`, and systemd's reading
    /// of it -- `STOPPING=` wins over the others. Technique: the state
    /// transitions, from each state, and words that are not the stop.
    #[test]
    fn a_life_stops_from_its_stopping_for_good() {
        let life = Life::starting();
        assert!(!life.stopping(), "starting");
        life.told("STATUS=STOPPING=1\nWATCHDOG=1\nSTOPPING=0\nSTOPPING=1 ");
        assert!(!life.stopping(), "no line is STOPPING=1");
        life.told("READY=1\nRELOADING=1\nMONOTONIC_USEC=1");
        assert!(!life.stopping(), "a start and a reload are no stop");
        life.told("STATUS=closing\nSTOPPING=1");
        assert!(life.stopping(), "told it stops");
        life.told("READY=1");
        assert!(life.stopping(), "never back");
        life.told("STOPPING=1");
        assert!(life.stopping(), "told again");
    }

    /// The words a notification may hold, `STOPPING=1` among others.
    fn word() -> impl proptest::strategy::Strategy<Value = &'static str> {
        proptest::sample::select(vec![
            "READY=1",
            "STOPPING=1",
            "RELOADING=1",
            "WATCHDOG=1",
            "STATUS=STOPPING=1",
            "STOPPING=0",
            "",
        ])
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Oracle: the life is stopping exactly where some notification so
        /// far held `STOPPING=1`, however the words are grouped into
        /// notifications.
        #[test]
        fn a_life_stops_exactly_from_its_first_stopping(
            notifications in proptest::collection::vec(
                proptest::collection::vec(word(), 0..4),
                0..12,
            ),
        ) {
            let life = Life::starting();
            let mut stopping = false;
            for words in &notifications {
                life.told(&words.join("\n"));
                stopping |= words.contains(&"STOPPING=1");
                proptest::prop_assert_eq!(life.stopping(), stopping);
            }
        }
    }
}

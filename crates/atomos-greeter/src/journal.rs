// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What the greeter says in the journal at more than one place, each
//! message said by its one function here (C-WARNINGS-2, CONTRIBUTING §6a):
//! the one place its catalogue entry is named, which every place that says
//! it calls, the caller's line kept as the entry's own (`#[track_caller]`).
//! Each takes the journal it says to -- [`atomos_journal::Process`] for the
//! process's, or the one a test hands through the code -- and the text.

use std::fmt::Display;

use atomos_journal::message::greeter::GREETER_CONNECTION_LOST;
use atomos_journal::{Journal, Priority};

/// Says to `journal`, as an error, that the connection to the login daemon
/// is lost or ended: `text`.
#[track_caller]
pub fn connection_lost(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Error, &GREETER_CONNECTION_LOST, text);
}

#[cfg(test)]
mod tests {
    use atomos_journal::message::greeter::GREETER_CONNECTION_LOST;
    use atomos_journal::{Priority, Recording};

    use super::connection_lost;

    /// Verifies: decision 0256 §2 (an entry of the catalogue, said at its
    /// priority); C-WARNINGS-2 (said at one place). Technique: one call.
    /// Oracle: the catalogue's entry and the priority the greeter said it
    /// at; the line said is the caller's.
    #[test]
    fn the_connection_lost_is_said_as_its_entry_at_error() {
        let mut journal = Recording::default();
        let caller = line!() + 1;
        connection_lost(&mut journal, "the login daemon hung up");
        assert_eq!(journal.entries.len(), 1);
        let entry = &journal.entries[0];
        assert_eq!(
            entry.message.map(|message| message.id),
            Some(GREETER_CONNECTION_LOST.id)
        );
        assert_eq!(entry.priority, Priority::Error);
        assert_eq!(entry.text, "the login daemon hung up");
        assert_eq!(entry.line, Some(caller));
    }
}

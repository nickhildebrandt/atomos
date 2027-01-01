// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What the polkit agent says in the journal at more than one place, each
//! message said by its one function here (C-WARNINGS-2, CONTRIBUTING §6a):
//! the one place its catalogue entry is named, which every place that says
//! it calls, the caller's line kept as the entry's own (`#[track_caller]`).
//! Each takes the journal it says to -- [`atomos_journal::Process`] for the
//! process's, or the one a test hands through the code -- and the text.

use std::fmt::Display;

use atomos_journal::message::polkit_agent::{POLKIT_AGENT_ENDED, POLKIT_AGENT_HELPER_UNREACHED};
use atomos_journal::{Journal, Priority};

/// Says to `journal`, as an error, that the agent ended without serving
/// its session: `text`.
#[track_caller]
pub fn ended(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Error, &POLKIT_AGENT_ENDED, text);
}

/// Says to `journal`, as a warning, that polkit's authentication helper
/// could not be asked or answered: `text`.
#[track_caller]
pub fn helper_unreached(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Warning, &POLKIT_AGENT_HELPER_UNREACHED, text);
}

#[cfg(test)]
mod tests {
    use atomos_journal::message::polkit_agent::{
        POLKIT_AGENT_ENDED, POLKIT_AGENT_HELPER_UNREACHED,
    };
    use atomos_journal::{Priority, Recording};

    use super::{ended, helper_unreached};

    /// Verifies: decision 0256 §2 (an entry of the catalogue, said at its
    /// priority); C-WARNINGS-2 (each said at one place). Technique:
    /// equivalence partitioning, one call of each function. Oracle: the
    /// catalogue's entries and the priorities the agent said them at; the
    /// line said is the caller's.
    #[test]
    fn each_message_is_said_as_its_entry_at_its_priority() {
        let mut journal = Recording::default();
        let caller = line!() + 1;
        ended(&mut journal, "no session");
        helper_unreached(&mut journal, "no helper");
        let said: Vec<_> = journal
            .entries
            .iter()
            .map(|entry| {
                (
                    entry.message.map_or("-", |message| message.id),
                    entry.priority,
                    entry.text.as_str(),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                (POLKIT_AGENT_ENDED.id, Priority::Error, "no session"),
                (
                    POLKIT_AGENT_HELPER_UNREACHED.id,
                    Priority::Warning,
                    "no helper"
                ),
            ]
        );
        assert_eq!(journal.entries[0].line, Some(caller));
    }
}

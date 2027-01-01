// SPDX-License-Identifier: Apache-2.0

//! A line made to warn (docs/boot/testd.md, "A line made to warn"): the
//! breaker of the claim that a start says at `warning` only what its list
//! names (roadmap M22.420). Handed the system credential [`WARNED`], the
//! daemon says what it holds at `warning`, as
//! [`TESTD_WARNED_AS_HANDED`], as it begins -- before its first line, which
//! ends the start's window a router's and a server's test reads -- so that
//! every start the claim holds says one line no list names, and the test
//! shows the claim failing on the machine, naming it. A machine handed
//! nothing says nothing.

use std::path::Path;

use atomos_journal::message::test_daemon::TESTD_WARNED_AS_HANDED;
use atomos_journal::{Journal, Priority};

/// The system credential whose text the daemon says at `warning` as it
/// begins.
pub(crate) const WARNED: &str = "/run/credentials/@system/atomos.warned";

/// Says the text of the credential at `handed`, trimmed, in `journal` at
/// `warning`, where it was handed and reads; nothing otherwise. Whether it
/// said it.
pub(crate) fn said(handed: &Path, journal: &mut dyn Journal) -> bool {
    let Ok(text) = std::fs::read_to_string(handed) else {
        return false;
    };
    journal.say(Priority::Warning, &TESTD_WARNED_AS_HANDED, text.trim());
    true
}

#[cfg(test)]
mod tests {
    use atomos_journal::message::test_daemon::TESTD_WARNED_AS_HANDED;
    use atomos_journal::{Priority, Recording};

    use super::said;

    /// Verifies: M22.420 (the breaker of a start's list, said by the
    /// machine's own daemon). Technique: equivalence classes -- the
    /// credential handed, and not. Oracle: the journal handed, which
    /// records each message said.
    #[test]
    fn the_line_handed_is_said_at_warning_and_nothing_where_none_was() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let handed = at.path().join("atomos.warned");
        std::fs::write(&handed, "a line no list names\n").expect("handed");
        let mut journal = Recording::default();
        assert!(said(&handed, &mut journal));
        assert_eq!(journal.said(), [TESTD_WARNED_AS_HANDED.id]);
        let warned: Vec<(Priority, &str)> = journal
            .of(&TESTD_WARNED_AS_HANDED)
            .iter()
            .map(|warned| (warned.priority, warned.text.as_str()))
            .collect();
        assert_eq!(warned, [(Priority::Warning, "a line no list names")]);
        let mut nothing = Recording::default();
        assert!(!said(&at.path().join("none"), &mut nothing));
        assert_eq!(nothing.said(), Vec::<&str>::new());
    }
}

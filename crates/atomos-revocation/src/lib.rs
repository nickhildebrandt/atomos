// SPDX-License-Identifier: Apache-2.0

//! What the machine's revocation source tells, said in the process's
//! journal (decision 0415 item 7): [`journaled`], the one say a product's
//! program hands its source.
//!
//! The source is `atomos-revocation-reader`'s, which links no journal:
//! what it has to say it hands its program as a value, an [`Event`], and
//! the program says it (D-20270102-1014), so that the build program, which
//! judges a certificate as the product does, says it as its own output and
//! links no journal. A product's program makes its source once in its
//! `main` and hands it this crate's [`journaled`]:
//!
//! ```
//! use atomos_revocation_reader::machine::Machine;
//!
//! let source = Machine::open(atomos_revocation::journaled)?;
//! assert!(source.unread().len() <= 3);
//! # Ok::<(), atomos_revocation_reader::machine::Unopened>(())
//! ```

#![forbid(unsafe_code)]

use atomos_journal::message::revocation::{
    REVOCATION_LIST_CURRENT, REVOCATION_LIST_LATE, REVOCATION_LIST_MISSING,
    REVOCATION_LIST_UNREADABLE, REVOCATION_PART_UNREAD, REVOCATION_SOURCE_ENDED,
};
use atomos_journal::{Journal, Priority};
use atomos_revocation_reader::machine::Event;

/// `event`, as the machine's source told it, said in the process's
/// journal: what a product's program hands its source to say what it
/// tells ([`atomos_revocation_reader::machine::Machine::open`]).
#[expect(
    clippy::needless_pass_by_value,
    reason = "the source hands each event to its program by value, as Machine::open takes where to hand it"
)]
pub fn journaled(event: Event) {
    said_in(&mut atomos_journal::Process, &event);
}

/// `event` said in `journal`: the catalogue's message of its kind, at its
/// priority, in the event's own text.
fn said_in(journal: &mut dyn Journal, event: &Event) {
    let (priority, message) = match event {
        Event::ListMissing => (Priority::Warning, &REVOCATION_LIST_MISSING),
        Event::ListUnreadable(_) => (Priority::Warning, &REVOCATION_LIST_UNREADABLE),
        Event::ListLate(_) => (Priority::Warning, &REVOCATION_LIST_LATE),
        Event::ListCurrent(_) => (Priority::Notice, &REVOCATION_LIST_CURRENT),
        Event::PartUnread(_) => (Priority::Warning, &REVOCATION_PART_UNREAD),
        Event::Ended(_) => (Priority::Error, &REVOCATION_SOURCE_ENDED),
    };
    journal.record(&atomos_journal::entry::Entry::new(
        priority,
        message,
        &event.to_string(),
    ));
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_cryptography::tls::revocation::Moment;
    use atomos_journal::{Priority, Recording};
    use atomos_revocation_reader::machine::{Ended, Event, Unread};

    use super::said_in;

    /// Verifies: REQ-REVOCATION-21. Technique: partition. Oracle: specification.
    ///
    /// Each kind of what the source tells is said as the catalogue's
    /// message of it, at its priority, with a way out, in the event's own
    /// text -- the one copy of it, which the build program says as its own
    /// output too (D-20270102-1014).
    #[test]
    fn each_event_is_said_as_its_message_in_its_own_text() {
        let moment = Moment(1_767_312_000_000);
        let events = [
            (
                Event::ListMissing,
                "revocation-list-missing",
                Priority::Warning,
            ),
            (
                Event::ListUnreadable(moment),
                "revocation-list-unreadable",
                Priority::Warning,
            ),
            (
                Event::ListLate(moment),
                "revocation-list-late",
                Priority::Warning,
            ),
            (
                Event::ListCurrent(moment),
                "revocation-list-current",
                Priority::Notice,
            ),
            (
                Event::PartUnread(Unread {
                    path: PathBuf::from("/var/lib/atomos/revocation/list"),
                    why: "at byte 0: not atomos-revocation-list".to_owned(),
                }),
                "revocation-part-unread",
                Priority::Warning,
            ),
            (
                Event::Ended(Ended {
                    why: "its wait failed".to_owned(),
                }),
                "revocation-source-ended",
                Priority::Error,
            ),
        ];
        for (event, id, priority) in events {
            let mut journal = Recording::default();
            said_in(&mut journal, &event);
            let [said] = journal.entries.as_slice() else {
                panic!("{event:?}: said {:?}", journal.entries);
            };
            let Some(message) = said.message else {
                panic!("{event:?}: said as no message");
            };
            assert_eq!(message.id, id);
            assert_eq!(said.priority, priority, "{id}");
            assert_eq!(said.text, event.to_string(), "{id}");
            assert!(
                message
                    .logged()
                    .is_some_and(|logged| !logged.remedy.is_empty()),
                "{id} says no way out"
            );
        }
        assert_eq!(
            Event::ListMissing.to_string(),
            "no revocation list: certificates of the public web are taken, their revocation not \
             known"
        );
    }
}

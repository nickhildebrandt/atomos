// SPDX-License-Identifier: Apache-2.0

//! A test whose code says through the process's journal -- an app's window,
//! run in the test's own process -- gives that journal a place of its own
//! before the first entry, and only then, and every way of saying an entry
//! reaches it whole (decision 0256 §1, "A test's journal").

use std::sync::{Arc, Mutex, PoisonError};

use atomos_journal::entry::Entry;
use atomos_journal::message::journal::ENTRIES_LEFT_OUT;
use atomos_journal::{Journal, Priority, Process, keep_the_stream, record, say, say_to};

/// Each entry said to it: its priority, its message and its identity.
type Lines = Vec<(Priority, String, Option<&'static str>)>;

/// The place the test gives the process's journal.
#[derive(Clone, Default)]
struct Given(Arc<Mutex<Lines>>);

impl Journal for Given {
    fn record(&mut self, entry: &Entry<'_>) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).push((
            entry.priority,
            entry.message.to_owned(),
            entry.identity.map(|message| message.name),
        ));
    }
}

/// State transition of the process's journal, oracle decision 0256 §1: not
/// yet made, it takes the place given; made, it keeps it, and neither a
/// second place nor the stream is taken. The three ways a program says an
/// entry -- `say`, `record` and the `Process` handed through its code --
/// each reach the place, in the order said.
#[test]
fn the_process_s_journal_says_to_the_place_given_before_its_first_entry_and_only_then() {
    let given = Given::default();
    assert!(say_to(given.clone()), "given first, the place is taken");
    say(Priority::Warning, &ENTRIES_LEFT_OUT, "said");
    record(&Entry::new(Priority::Notice, &ENTRIES_LEFT_OUT, "recorded"));
    Process.record(&Entry::new(
        Priority::Info,
        &ENTRIES_LEFT_OUT,
        "handed through",
    ));
    assert!(
        !say_to(Given::default()),
        "the process's journal is made once"
    );
    assert!(!keep_the_stream(), "and keeps its place");
    say(Priority::Error, &ENTRIES_LEFT_OUT, "said after");
    let lines = given
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(
        lines,
        [
            (
                Priority::Warning,
                "said".to_owned(),
                Some("entries-left-out")
            ),
            (
                Priority::Notice,
                "recorded".to_owned(),
                Some("entries-left-out")
            ),
            (
                Priority::Info,
                "handed through".to_owned(),
                Some("entries-left-out")
            ),
            (
                Priority::Error,
                "said after".to_owned(),
                Some("entries-left-out")
            ),
        ]
    );
}

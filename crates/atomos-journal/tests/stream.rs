// SPDX-License-Identifier: Apache-2.0

//! A program whose unit hands its standard error to the console as well
//! keeps the stream: its process's journal is text on standard error, made
//! so before its first entry, and only then (decision 0256).

use atomos_journal::entry::Entry;
use atomos_journal::message::journal::ENTRIES_LEFT_OUT;
use atomos_journal::{Journal as _, Priority, Process, keep_the_stream, record, say};

#[test]
fn the_stream_is_kept_only_where_it_is_asked_for_before_the_first_entry() {
    assert!(keep_the_stream(), "asked for first, the stream is kept");
    say(
        Priority::Info,
        &ENTRIES_LEFT_OUT,
        "said on standard error, as text",
    );
    assert!(!keep_the_stream(), "the process's journal is made once");
}

/// The variable that makes this test's own run the child of
/// [`say_record_and_a_handed_journal_reach_the_one_journal_of_the_process`].
const CHILD: &str = "ATOMOS_JOURNAL_TEST_CHILD";

/// The three ways a program says an entry -- `say`, `record` and the
/// `Process` it hands through its code -- reach the one journal of its
/// process, in the order said (decision 0256 §1, "One journal a process"),
/// and so does an entry an act waits on, said written there (decision 0033
/// as amended 2026-12-28, REQ-VAULT-358).
/// Technique: one case per way; the oracle is the child's standard error,
/// where the process's journal writes its text when no journald's stream
/// is named.
#[test]
fn say_record_and_a_handed_journal_reach_the_one_journal_of_the_process() {
    if std::env::var_os(CHILD).is_some() {
        say(Priority::Info, &ENTRIES_LEFT_OUT, "said");
        record(&Entry::new(
            Priority::Warning,
            &ENTRIES_LEFT_OUT,
            "recorded",
        ));
        Process.record(&Entry::new(
            Priority::Notice,
            &ENTRIES_LEFT_OUT,
            "handed through",
        ));
        Process
            .written(&Entry::new(
                Priority::Notice,
                &ENTRIES_LEFT_OUT,
                "written, an act waiting on it",
            ))
            .unwrap_or_else(|error| panic!("not written: {}", atomos_error::said(&error)));
        return;
    }
    let program = std::env::current_exe()
        .unwrap_or_else(|error| panic!("this test's program: {}", atomos_error::said(&error)));
    let ran = atomos_testkit::run::Run::new(program)
        .args([
            "--exact",
            "say_record_and_a_handed_journal_reach_the_one_journal_of_the_process",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .env("JOURNAL_STREAM", "")
        .output()
        .unwrap_or_else(|error| panic!("the child: {}", atomos_error::said(&error)));
    assert!(ran.status.success(), "{ran:?}");
    assert_eq!(
        String::from_utf8_lossy(&ran.stderr),
        "<6>[entries-left-out] said\n<4>[entries-left-out] recorded\n\
         <5>[entries-left-out] handed through\n\
         <5>[entries-left-out] written, an act waiting on it\n"
    );
}

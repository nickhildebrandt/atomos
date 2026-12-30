// SPDX-License-Identifier: Apache-2.0

//! The first capture of a process, opened while another thread is still
//! asking whether a statement is listened to: `tracing` keeps one answer per
//! statement for the whole process, and while it knows a single log it asks
//! that thread's log alone, under no lock (tracing-core 0.1.36's
//! `Dispatchers::rebuilder`, `Rebuilder::JustOne`). An answer asked before
//! the capture was known and kept after it outlives the capture's own. One
//! test, in a binary of its own, so that it is the process's first capture.
//!
//! This holds `tracing` to the fault as it stands: the day the line is
//! heard here, `tracing` registers a statement under its lock (the change
//! proposed upstream), and the binaries kept apart for it --
//! atomos-engine's `variables_logged.rs` -- may join their neighbours again.
//! `heard_first_act.rs` holds the way round it.

#[path = "heard_first/halting.rs"]
mod halting;

/// Requirement: what a capture cannot hear is known, not met by chance
/// (CONTRIBUTING §5d rule 43). Technique: the order forced -- a thread whose
/// log is the only one the process knows reaches the statement first and is
/// held inside the question; the process's first capture opens; the thread
/// then answers "never". Oracle: tracing-core's code -- the capture misses
/// its own thread's line.
#[test]
fn a_statement_asked_about_while_the_first_capture_opens_is_lost_to_it() {
    let (first, go) = halting::asking(|| ());
    let log = atomos_testkit::heard::listen();
    go.send(()).expect("the first thread answers");
    first.join().expect("said");
    halting::say("its own");
    assert_eq!(
        log.heard(),
        [],
        "tracing kept the capture's answer: the binaries kept apart for its \
         fault may join their neighbours again"
    );
}

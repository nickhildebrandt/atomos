// SPDX-License-Identifier: Apache-2.0

//! `heard_first.rs`'s order, where every thread opens its capture as its
//! first act: once a capture is open the process knows two logs for good,
//! the test kit's `UNHEARD` and the capture's, and `tracing` asks a
//! statement's question under its lock, so a capture opened meanwhile is
//! made known only after the answer and answers after it. One test, in a
//! binary of its own, so that its captures are the process's first.

#[path = "heard_first/halting.rs"]
mod halting;

/// Requirement: a line is heard by the capture of the thread it is said on,
/// whatever another thread was asked about its statement while the capture
/// opened, where every thread's first act is its capture (CONTRIBUTING §5d
/// rule 43). Technique: `heard_first.rs`'s order -- a thread reaches the
/// statement first and is held inside the question; a capture opens on
/// another; the first thread answers "never" -- with the first thread's
/// capture open before it reached anything. Oracle: the other capture holds
/// its own thread's line.
#[test]
fn a_statement_asked_about_while_a_capture_opens_is_heard_where_every_capture_came_first() {
    let (first, go) = halting::asking(atomos_testkit::heard::listen);
    // On a thread of its own: its capture is made known only once the
    // first thread has answered, which `go` lets it do.
    let other = std::thread::spawn(|| {
        let log = atomos_testkit::heard::listen();
        halting::say("its own");
        log.heard()
    });
    go.send(()).expect("the first thread answers");
    first.join().expect("said");
    assert_eq!(
        other.join().expect("heard"),
        [(tracing::Level::INFO, "its own".to_owned())]
    );
}

// SPDX-License-Identifier: Apache-2.0

//! A capture that is the only one its process knows: here `tracing`, were it
//! left to itself, would take whether a statement is listened to from the
//! thread that reaches it first and keep that answer for every thread
//! (tracing-core's `Dispatchers::rebuilder`). One test, in a binary of its
//! own, so that no other capture is open beside it -- in the crate's unit
//! tests a sibling's capture may be, and hide the fault.

/// Requirement: a line is heard by the capture of the thread it is said on,
/// whichever thread reached its statement first. Technique: one statement,
/// reached first on a thread no capture listens to, then on the capture's
/// own, the capture the only one of the process. Oracle: the capture holds
/// the second line, and only it.
#[test]
fn a_statement_first_reached_where_nobody_listens_is_heard_where_a_capture_does() {
    fn say(whose: &str) {
        tracing::info!("{whose}");
    }
    let log = atomos_testkit::heard::listen();
    std::thread::spawn(|| say("nobody's")).join().expect("said");
    say("its own");
    assert_eq!(log.heard(), [(tracing::Level::INFO, "its own".to_owned())]);
}

// SPDX-License-Identifier: Apache-2.0

//! A capture that is the only one its process knows: here `tracing`, were it
//! left to itself, would take whether a statement is listened to from the
//! thread that reaches it first and keep that answer for every thread
//! (tracing-core's `Dispatchers::rebuilder`). One test, in a binary of its
//! own, so that no other capture is open beside it -- in the crate's unit
//! tests a sibling's capture may be, and hide the fault.

/// Requirement: a line is heard by the capture of the thread it is said on,
/// whichever thread reached its statement first -- and while the log
/// nobody speaks to is the only log the process knows, no statement is
/// reached at all: there `tracing` would ask the thread that reaches one
/// whether it is heard, without the lock that orders the first capture's
/// own answer, and keep that answer after the capture's (2026-12-27, the
/// engine's variables test). Technique: one statement, reached first on a
/// thread no capture listens to, then on the capture's own, the capture
/// the only one of the process; the level `tracing` lets statements be
/// reached at, read before the capture and with it. Oracle: none before it,
/// the capture's own, `debug`, with it; the capture holds the second line,
/// and only it.
#[test]
fn a_statement_first_reached_where_nobody_listens_is_heard_where_a_capture_does() {
    use tracing::level_filters::LevelFilter;
    fn say(whose: &str) {
        tracing::info!("{whose}");
    }
    atomos_testkit::heard::unheard_known();
    assert_eq!(LevelFilter::current(), LevelFilter::OFF, "unheard alone");
    let log = atomos_testkit::heard::listen();
    assert_eq!(LevelFilter::current(), LevelFilter::DEBUG, "with a capture");
    std::thread::spawn(|| say("nobody's")).join().expect("said");
    say("its own");
    assert_eq!(log.heard(), [(tracing::Level::INFO, "its own".to_owned())]);
}

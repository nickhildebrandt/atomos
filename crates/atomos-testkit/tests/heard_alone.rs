// SPDX-License-Identifier: Apache-2.0

//! A capture that is the only listener its process knows, in a binary of
//! its own, so that no other capture is open beside it -- in the crate's
//! unit tests a sibling's capture may be, and hide a fault: whether a line
//! is heard is asked of the thread it is said on, whichever thread reached
//! its statement first.

use atomos_journal::Priority;

/// The message the test's line is an instance of.
static SAID: atomos_catalogue::Entry = atomos_catalogue::Entry {
    id: "said-by-the-lone-capture-s-test",
    category: atomos_catalogue::Category::Build,
    kind: atomos_catalogue::Kind::Information,
    known: atomos_catalogue::Known::Operation,
    subject: None,
    title: "The lone capture's test said a line",
    impact: None,
    explanation: atomos_catalogue::Explanation::Logged(&atomos_catalogue::journal::Logged {
        explanation: "The line the test of a capture alone in its process says.",
        remedy: "Nothing.",
        finding: None,
    }),
    message_id: Some(atomos_catalogue::journal::MessageId::new(
        0x7a4e_19c3_d062_4f8b_b1a9_3e5d_c0f7_2864,
    )),
};

/// Verifies: REQ-OBSERVE-380. Technique: scenario. Oracle: specification
/// -- the capture holds the second line, and only it. A line is heard by
/// the capture of the thread it is said on, whichever thread reached its
/// statement first: one statement, reached first on a thread no capture
/// listens to, then on the capture's own, the capture the only listener of
/// the process.
#[test]
fn a_statement_first_reached_where_nobody_listens_is_heard_where_a_capture_does() {
    fn say(whose: &str) {
        atomos_journal::event!(Info, &SAID, "{whose}");
    }
    let log = atomos_testkit::heard::listen();
    std::thread::spawn(|| say("nobody's")).join().expect("said");
    say("its own");
    assert_eq!(log.heard(), [(Priority::Info, "its own".to_owned())]);
}

// SPDX-License-Identifier: Apache-2.0

//! A statement first reached before anyone in the process listened, in a
//! binary of its own, so that no capture has been opened when it is: the
//! shape `tracing` once got wrong for the tests, which kept the answer of
//! the thread that reached a statement first for the whole process, so that
//! the first capture opened beside it could miss every line of it
//! (open-reds row 74; `atomos_journal::event` asks each line of the thread
//! it is said on instead).

use atomos_journal::Priority;

/// The message the test's lines are instances of.
static SAID: atomos_catalogue::Entry = atomos_catalogue::Entry {
    id: "said-before-anyone-listened-s-test",
    category: atomos_catalogue::Category::Build,
    kind: atomos_catalogue::Kind::Information,
    known: atomos_catalogue::Known::Operation,
    subject: None,
    title: "The test of a statement reached before anyone listened said a line",
    impact: None,
    explanation: atomos_catalogue::Explanation::Logged(&atomos_catalogue::journal::Logged {
        explanation: "The line the test of a statement first reached before any capture says.",
        remedy: "Nothing.",
        finding: None,
    }),
    message_id: Some(atomos_catalogue::journal::MessageId::new(
        0x3c81_5e07_a9d4_4b62_8f1e_d570_26b9_c43a,
    )),
};

/// Verifies: REQ-OBSERVE-380. Technique: scenario. Oracle: specification
/// -- the capture holds its own thread's line, and only it. A line is heard
/// by the capture of the thread it is said on, whatever was answered for
/// its statement before: one statement, reached first on a thread while the
/// process had never listened, then, after the process's first capture
/// opened, on that capture's thread.
#[test]
fn a_statement_reached_before_anyone_listened_is_heard_by_the_first_capture() {
    fn say(whose: &str) {
        atomos_journal::event!(Info, &SAID, "{whose}");
    }
    std::thread::spawn(|| say("before anyone listened"))
        .join()
        .expect("said");
    let log = atomos_testkit::heard::listen();
    say("its own");
    assert_eq!(log.heard(), [(Priority::Info, "its own".to_owned())]);
}

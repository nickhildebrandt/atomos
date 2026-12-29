// SPDX-License-Identifier: Apache-2.0

//! The messages of every test, through the test kit (`atomos-testkit`):
//! what it says to the build side's events (`atomos_journal::event`) as a
//! test runs, which the display of a test program and a test's capture
//! hear.

use super::declaration::messages;

messages! {
    /// A golden file, written where it was blessed or made.
    GOLDEN_WRITTEN = {
        id: "golden-written",
        message_id: 0x5af7_8226_be18_433b_a838_795a_61d8_5a58,
        kind: Operational,
        category: Test,
        title: "A golden file was written",
        explanation: "A test run blessed, with ATOMOS_BLESS=1, wrote what it \
                      made to its golden file where the file held other \
                      bytes or none: the line says what was written, and \
                      the entry's ATOMOS_GOLDEN names the file.",
        remedy: "Review the golden file's change before it is committed, as \
                 a change of what the test holds.",
        finding: None,
    };
}

// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-testd, the test daemon laid in a test machine's
//! layer alone and in no image that ships: it answers the machine's claims
//! on the line `atomos test` reads, and says what it is handed to say in
//! the machine's journal. Its records of the round are its line's, never
//! these.

use super::declaration::messages;

messages! {
    /// The daemon was handed a line to say at `warning` as it begins: the
    /// breaker of the claim that a start says at `warning` only what its
    /// list names (roadmap M22.420).
    TESTD_WARNED_AS_HANDED = {
        id: "testd-warned-as-handed",
        message_id: 0xebe8_4401_1acd_4419_97c0_6141_e04c_a91f,
        kind: Operational,
        category: Test,
        title: "The test daemon said the warning it was handed",
        explanation: "The test that started this machine handed its test \
                      daemon the system credential atomos.warned, and the \
                      daemon said what it holds at warning as it began, \
                      before its first line: a line no start's list names, \
                      by which the test shows that its claim on the start's \
                      warnings fails where a line nobody listed is said. The \
                      entry's text is the credential's.",
        remedy: "Nothing: a test asked for it. A machine no test started is \
                 never handed the credential.",
        finding: None,
    };
}

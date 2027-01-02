// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-terminald, the daemon that holds a terminal's
//! controlling side for the Console: its end, a failure of the terminal
//! other than the program's end, and the answers a program that never reads
//! its input was not given.

use super::declaration::messages;

messages! {
    /// The daemon could not take the terminal it was handed, or its loop
    /// failed, and it ended.
    TERMINALD_ENDED = {
        id: "terminald-ended",
        message_id: 0x6d22_e0ec_7fc5_46b5_91e6_4be4_21f6_81fc,
        kind: Operational,
        category: Reliability,
        title: "A terminal's daemon ended",
        explanation: "atomos-terminald, which holds the controlling side of \
                      one of the Console's terminals, reads what its \
                      program writes and answers the program's questions, \
                      ended with a failure, for the reason the entry says: \
                      it was handed no controlling side of a \
                      pseudo-terminal under the name controller, or its \
                      loop failed. The terminal's program reads no answer \
                      from it any more, and once nothing reads what it \
                      writes, it waits.",
        remedy: "Where it was handed no controlling side, the unit that \
                 started it is wrong: read the entries of the unit the \
                 entry names just before this one.",
        finding: None,
    };

    /// Reading or writing the terminal failed for a cause other than its
    /// program's end.
    TERMINALD_TERMINAL_FAILED = {
        id: "terminald-terminal-failed",
        message_id: 0x4134_56a0_7c1c_48bc_b76d_95be_c0ca_a19a,
        kind: Operational,
        category: Reliability,
        title: "A terminal's daemon could not read or write its terminal",
        explanation: "atomos-terminald read or wrote the controlling side of \
                      its terminal, and the kernel answered with the failure \
                      the entry says, not with the end of the terminal's \
                      program. The daemon reads the terminal no more: it \
                      keeps the screen it holds for as long as it keeps a \
                      finished program's, and then ends.",
        remedy: "Nothing to do for the terminal; its program may have to be \
                 started again in a new one.",
        finding: None,
    };

    /// A program asked its terminal more than it read of the answers, and
    /// answers were dropped.
    TERMINALD_ANSWERS_DROPPED = {
        id: "terminald-answers-dropped",
        message_id: 0xc2c8_2b67_150a_446e_a650_4752_f59d_50fb,
        kind: Operational,
        category: Reliability,
        title: "A terminal's program was not given every answer it asked for",
        explanation: "A program in a terminal asked the terminal questions -- \
                      its attributes, the cursor's place, a colour -- and \
                      read none of the answers, until the answers waiting \
                      for it reached the daemon's bound of 64 KiB; the \
                      daemon gave it no answer beyond it, nor any after \
                      it until the program had read every answer waiting, \
                      and says so once for the terminal. A program that \
                      prints a file holding such questions, as cat does, \
                      asks and never reads.",
        remedy: "Nothing.",
        finding: None,
    };
}

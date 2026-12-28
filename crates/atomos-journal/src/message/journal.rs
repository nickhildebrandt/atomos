// SPDX-License-Identifier: Apache-2.0

//! The messages every program says through this crate: what the journal
//! itself does with what a program says, and what a serving loop met.

use super::Message;
use super::declaration::messages;

messages! {
    /// A program left out entries of one line of its source, for their
    /// number: [`crate::limit`].
    ENTRIES_LEFT_OUT = Message {
        id: 0xfdac_e22a_75b8_4508_b6bb_5001_fb22_5e10,
        name: "entries-left-out",
        subject: "Entries left out for their number",
        explanation: "One line of the program's source said more entries within \
                      the interval than the journal takes from it, and the rest \
                      were left out, counted. The entry names the line, how many \
                      were left out and in how long. A program that says the same \
                      thing that often is usually caught in a loop: something it \
                      needs failing again at once, such as a permission refused \
                      or a peer that is not there.",
        remedy: "Read the entries of the same program just before this one: the \
                 first of the run says what failed. Mend that cause; the entries \
                 stop by themselves.",
        finding: None,
    };

    /// A sender that does not wait left out entries journald did not take
    /// at once, and counted them (decision 0352): a debug entry, or any
    /// entry of a thread that must never wait ([`crate::System::unwaiting`]).
    ENTRIES_NOT_WAITED_FOR = Message {
        id: 0x7a6d_cf1e_2181_404c_8640_2a71_691d_64d9,
        name: "entries-not-waited-for",
        subject: "Entries left out that journald did not take at once",
        explanation: "The program sent entries without waiting -- its debug \
                      entries, or every entry of a thread whose deadline does not \
                      allow it to wait, such as the compositor's frame -- and \
                      journald did not take some at once: its queue was full, or \
                      an entry was larger than one datagram holds. Those were \
                      left out and counted. ATOMOS_LEFT_OUT is how many were \
                      left out since the last that went through.",
        remedy: "Nothing, where it is rare. Where it is often, journald is \
                 behind for long: read what else the machine says at that time, \
                 and how busy its processor and its disk are. Where it is every \
                 time one entry is said, that entry is too large: say less in it.",
        finding: None,
    };

    /// A program whose detail the image raises says so once, at debug, as
    /// its journal is made (decision 0352): its first entry in the
    /// diagnostic record, which the claim that the detail reaches every
    /// component reads.
    DETAIL_RAISED = Message {
        id: 0x835d_4d3e_00c0_4f1d_887a_c290_16e8_7dec,
        name: "detail-raised",
        subject: "The program says its debug entries",
        explanation: "The machine's image raises the detail of the component this \
                      program is part of (its diagnostics block), and the program \
                      says its debug entries into the diagnostic record until the \
                      day ATOMOS_DIAGNOSTICS_EXPIRES names, or for this run alone \
                      where systemd raised it after a failure and no day is \
                      named. Said once, as the program's journal is made.",
        remedy: "Nothing, while somebody looks for a fault on purpose. Once it is \
                 found, roll out the image without the diagnostics block.",
        finding: None,
    };

    /// A serving loop could not accept a connection, at the first, second,
    /// fourth failure in a row and on: [`crate::accepting`].
    CONNECTION_NOT_ACCEPTED = Message {
        id: 0x16fd_6dc8_39b9_44b2_9e0d_cf10_9d8f_44ce,
        name: "connection-not-accepted",
        subject: "A connection could not be accepted",
        explanation: "The program serves a socket and could not accept a \
                      connection on it, as many times in a row as the entry \
                      says. Each failure waits twice as long as the one before, \
                      up to a second, and a run is said at its first, second, \
                      fourth and eighth failure and on. At the error level the \
                      process or the machine has run out of something -- open \
                      files (EMFILE, ENFILE), memory or buffers -- and nothing \
                      but time or a person mends it; at the warning level a \
                      client went before its connection was taken.",
        remedy: "At the error level, see what holds the program's descriptors \
                 or the machine's memory, and mend that; the program goes on \
                 by itself, and says when it accepts again. At the warning \
                 level nothing, unless the entries go on.",
        finding: None,
    };

    /// A serving loop accepts again after a run of failures.
    ACCEPTING_AGAIN = Message {
        id: 0x32a5_c580_d537_40aa_b558_6ea3_6548_716d,
        name: "accepting-again",
        subject: "Connections are accepted again",
        explanation: "The program accepted a connection after a run of \
                      failures to accept, whose number the entry says: the run \
                      is over.",
        remedy: "Nothing.",
        finding: None,
    };
}

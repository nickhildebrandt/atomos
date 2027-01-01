// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-authority, atomos's own polkit, which answers on
//! the system bus who may act (decision 0297 point 4). Its decisions are
//! the access records of [`super::access`]; these are its own life's.

use super::declaration::messages;

messages! {
    /// The system bus ended the authority's connection, and it stopped.
    AUTHORITY_BUS_ENDED = {
        id: "authority-bus-ended",
        message_id: 0xb69f_e301_06a8_f1dc_4de6_b5d4_bbd1_b00f,
        kind: Operational,
        category: Build,
        title: "The authority stopped as the system bus ended",
        explanation: "The system bus closed atomos's authority's connection, as it does \
                      when the machine stops, and the authority stopped with it. Until \
                      the bus starts it again for the next check, logind, systemd and \
                      every other mechanism that asks polkit's name are answered that \
                      nobody serves it, and they grant nothing that needs a check.",
        remedy: "Nothing while the machine stops. Otherwise the bus's own entries say \
                 why it ended.",
        finding: None,
    };

    /// The authority could not serve: its table, the accounts or the bus.
    AUTHORITY_NOT_SERVING = {
        id: "authority-not-serving",
        message_id: 0x9275_7490_2c08_9e20_0830_9890_9146_08f9,
        kind: Operational,
        category: Reliability,
        title: "The authority could not serve and stopped",
        explanation: "atomos's authority stopped for the reason the entry gives: its \
                      table of the image's actions could not be read, systemd's user \
                      database did not list the machine's accounts, the system bus could \
                      not be reached, or its connection failed while it served. Nobody \
                      answers polkit's name meanwhile, so logind, systemd and every \
                      mechanism grant nothing that needs a check.",
        remedy: "Where the table cannot be read, the image is not as its build laid it: \
                 build it again. A user database that does not answer is mended as \
                 user-database-not-answering says. Otherwise the reason names what \
                 failed; systemd starts the authority again at the next check.",
        finding: None,
    };

    /// A check's subject was refused: the process it names could not be
    /// told for certain.
    AUTHORITY_SUBJECT_REFUSED = {
        id: "authority-subject-refused",
        message_id: 0x862c_484c_c2ec_bab5_e695_dab2_63cf_3abb,
        kind: Operational,
        category: Security,
        title: "The authority refused a check whose subject it could not tell",
        explanation: "A mechanism asked atomos's authority whether a process may act, and \
                      named the process so that the authority could not tell it for \
                      certain: by its number alone or with a start time of 0, with a \
                      start time or a user that is not the process's, or by a process \
                      that ended or changed who it runs as while it was read. A number \
                      alone may name another process by the time it is read, one that \
                      runs as root among them, so the check is refused, never decided \
                      for whoever holds the number. The entry gives the reason; it never \
                      repeats the process's command line.",
        remedy: "Where the mechanism is atomos's own or the image's, it names its subject \
                 by a pidfd or by its bus name, and the entry is a fault of its: report \
                 it. Where a process ended or ran another program while it was checked, \
                 nothing: it asks again.",
        finding: None,
    };
}

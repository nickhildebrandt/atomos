// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-resident, which holds the way to sleep and back
//! in memory (decision 0400).

use super::Message;
use super::declaration::messages;

messages! {
    /// The holder was started with more than the one word it takes.
    RESIDENT_STARTED_WRONGLY = Message {
        id: 0x5273_49fa_5049_47fa_ab0e_5a41_b204_bd39,
        name: "resident-started-wrongly",
        subject: "The holder of the way to sleep was started wrongly",
        explanation: "atomos-resident takes one word at most, the path of the list \
                      it holds, and was given more; it ended at once and holds \
                      nothing, so the way to sleep and back is read from the disk \
                      as the machine goes to sleep.",
        remedy: "Start it as its unit does, with no word or the list's path; a unit \
                 that starts it otherwise is no unit of atomos's.",
        finding: None,
    };

    /// The holder could not start to hold: its signals or its list.
    RESIDENT_NOT_STARTED = Message {
        id: 0x643b_a632_56ff_46b6_a7bb_1435_e663_11a5,
        name: "resident-not-started",
        subject: "The way to sleep and back is not held in memory",
        explanation: "atomos-resident could not take the signals that end it, or \
                      could not read the list of the files the way to sleep and \
                      back reads, which the image's build writes; the entry says \
                      which, and why. It ended and holds nothing, so a lid closed \
                      may wait for a disk that sleeps.",
        remedy: "Where the list is missing or not in its form, the image is not as \
                 its build wrote it: install the release again. Otherwise report \
                 the entry.",
        finding: None,
    };

    /// A file of the list could not be held.
    RESIDENT_FILE_UNHELD = Message {
        id: 0x1cbd_c629_6d80_46c2_89cd_28f1_c980_a2af,
        name: "resident-file-unheld",
        subject: "A file the way to sleep reads is not held in memory",
        explanation: "atomos-resident could not open, map or lock one file of its \
                      list; the entry names it and why. The others are held, and \
                      this one is read from the disk where the way to sleep needs \
                      it.",
        remedy: "Where the file is gone, the image is not as its build wrote it: \
                 install the release again. Where the lock was refused, the unit's \
                 bound of locked memory is too small for the list: report it.",
        finding: None,
    };

    /// The holder holds what its list names.
    RESIDENT_HELD = Message {
        id: 0xc545_075c_1ba8_48ca_85ca_ff2a_51c3_d7f9,
        name: "resident-held",
        subject: "The way to sleep and back is held in memory",
        explanation: "atomos-resident holds the files of its list in memory, locked, \
                      until it is stopped; the entry says how many of the list's files \
                      and how much memory they hold. It is said as a warning where a file could not \
                      be held, which an entry before it names.",
        remedy: "Nothing, where every file is held.",
        finding: None,
    };

    /// The holder let go of what it held.
    RESIDENT_LET_GO = Message {
        id: 0xea3c_6ffd_3c49_4333_96d5_3f31_9325_418f,
        name: "resident-let-go",
        subject: "The way to sleep and back is no longer held in memory",
        explanation: "atomos-resident ended and let go of what it held: systemd \
                      stopped it, as the machine stops, or its wait for the signal \
                      failed, which the entry says.",
        remedy: "Nothing, where the machine stops. Otherwise report the entry.",
        finding: None,
    };
}

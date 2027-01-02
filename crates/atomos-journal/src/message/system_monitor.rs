// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-system-monitor, the System Monitor of the atomos
//! Desktop: the machine's state and a process's files it could not read,
//! and the processes past its list. What it says as every app does -- its
//! translations, a setting -- is said by [`super::desktop`]'s messages.

use super::declaration::messages;

messages! {
    /// The state of the machine could not be read.
    SYSTEM_MONITOR_SYSTEM_UNREAD = {
        id: "system-monitor-system-unread",
        message_id: 0xf9e9_7e54_dd9e_494a_9fac_1235_ec66_6438,
        kind: Operational,
        category: Reliability,
        title: "The System Monitor could not read the state of the machine",
        explanation: "The System Monitor reads the machine's processes, \
                      processors, memory, disks and network from /proc and \
                      /sys, and the names of the accounts from /etc/passwd. \
                      They could not be read, for the reason the entry \
                      says. Said as an error as the program starts -- its \
                      window then shows nothing of the machine -- and as a \
                      warning at a reading that failed later, after which \
                      the window keeps what it read last and a toast said \
                      so. A firmware's word on the memory installed that \
                      does not read is said as a warning as the program \
                      starts, after which the window says the memory the \
                      system can use alone.",
        remedy: "See that /proc is mounted and /etc/passwd may be read. A \
                 file of the kernel's refused as larger than the System \
                 Monitor reads is a defect of atomos: report the entry, with \
                 the file it names.",
        finding: None,
    };

    /// A process's files could not be read for its dialog.
    SYSTEM_MONITOR_PROCESS_UNREAD = {
        id: "system-monitor-process-unread",
        message_id: 0x0c7d_37eb_be8e_4e18_b483_2935_2ce5_0604,
        kind: Operational,
        category: Reliability,
        title: "The System Monitor could not read a process's files",
        explanation: "The person opened a dialog of a process -- its \
                      properties, memory maps or open files -- and the \
                      process's files under /proc could not be read, for \
                      the reason the entry says: most often the process is \
                      another account's, whose files the kernel refuses. \
                      The dialog's banner says so; a failure is said once \
                      while the banner shows it.",
        remedy: "Nothing, where the process is another account's: only its \
                 owner or the administrator may read it.",
        finding: None,
    };

    /// More processes run than the list holds.
    SYSTEM_MONITOR_PROCESSES_OMITTED = {
        id: "system-monitor-processes-omitted",
        message_id: 0x7862_87fc_7c16_440e_ba70_9081_30cc_f2dd,
        kind: Operational,
        category: Reliability,
        title: "The System Monitor lists fewer processes than run",
        explanation: "The System Monitor lists at most a bounded number of \
                      processes, so that a machine with very many does not \
                      hold its window up. More ran, and the number of them \
                      the entry gives is not listed; a toast said so. It is \
                      said once while it lasts.",
        remedy: "Nothing, where the machine runs that many on purpose. \
                 Otherwise find what starts them: a process that forks \
                 without end fills the machine's table of processes.",
        finding: None,
    };
}

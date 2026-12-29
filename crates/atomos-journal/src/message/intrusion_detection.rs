// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-intrusion-detection, the engine that reads a copy
//! of every served network's frames on the sockets the reconciler hands it
//! (decision 0402, roadmap M5.256 and M21.6).

use super::declaration::messages;

messages! {
    /// The engine was started with its connection elsewhere than the
    /// descriptor its unit hands it, and ends.
    INTRUSION_DETECTION_MISPLACED = {
        id: "intrusion-detection-misplaced",
        message_id: 0xc3b2_f0a1_8f9c_08c1_8ff9_bfbb_5061_a876,
        kind: Operational,
        category: Build,
        title: "The intrusion detection engine found its connection misplaced",
        explanation: "The engine is started by its socket's unit with the \
                      reconciler's connection at one descriptor, the first \
                      after standard error. It was found at another, which \
                      the entry names, so the engine was not started as its \
                      unit starts it, and it ends without reading a frame: \
                      the networks are not watched.",
        remedy: "Start the engine only through its unit. Where the unit \
                 started it, compare the unit with the one the image \
                 carries; a changed unit is a fault of the image.",
        finding: None,
    };
    /// The reconciler's call could not be served, and the engine ends.
    INTRUSION_DETECTION_UNSERVED = {
        id: "intrusion-detection-unserved",
        message_id: 0x580a_1d0e_f6e6_f0bc_2187_debc_7992_ad44,
        kind: Operational,
        category: Security,
        title: "The intrusion detection engine could not serve the reconciler's call",
        explanation: "The engine serves one call of the reconciler's: the \
                      networks to watch and a capture socket for each. The \
                      call was refused, did not come in time, or its \
                      connection ended; or a socket could not be placed, or \
                      the engine does not fit the memory it is given. The \
                      entry says which, the reconciler was answered where it \
                      could be, and the engine ends: the networks are not \
                      watched until the reconciler starts it again.",
        remedy: "Read the reason the entry gives and the reconciler's entries \
                 of the same moment. A memory bound the engine does not fit \
                 is the hardware record's part for it; a socket not placed is \
                 a fault of the kernel's descriptors the entry names.",
        finding: None,
    };
    /// The engine's list of system calls could not be read, so it cannot
    /// confine itself, and it ends before it reads a frame.
    INTRUSION_DETECTION_UNCONFINABLE = {
        id: "intrusion-detection-unconfinable",
        message_id: 0x4cf3_7602_46e2_1c2a_4e48_4764_2da7_965b,
        kind: Operational,
        category: Security,
        title: "The intrusion detection engine could not confine itself",
        explanation: "Before its first frame the engine restricts itself to \
                      the system calls it needs, read from the list its \
                      build compiled in. That list could not be read, for \
                      the reason the entry gives, and the engine ends rather \
                      than read a network's frames unconfined: the networks \
                      are not watched.",
        remedy: "The program is not the one its build made: install the \
                 image again and report the entry.",
        finding: None,
    };
    /// The engine is confined and watches its networks.
    INTRUSION_DETECTION_WATCHING = {
        id: "intrusion-detection-watching",
        message_id: 0xcef7_7ac7_6372_f538_1e43_d02e_2aea_854f,
        kind: Operational,
        category: Security,
        title: "The intrusion detection engine watches its networks",
        explanation: "The engine took the reconciler's call, placed a \
                      capture socket for each network it names and confined \
                      itself; from here it reads every network's frames. The \
                      entry names how many networks it watches.",
        remedy: "Nothing: the networks are watched.",
        finding: None,
    };
    /// The connection to the reconciler failed while the engine served,
    /// and the engine ends.
    INTRUSION_DETECTION_CONNECTION_FAILED = {
        id: "intrusion-detection-connection-failed",
        message_id: 0x9cb0_5b21_20bf_5a62_fefd_9e29_4529_6fed,
        kind: Operational,
        category: Security,
        title: "The intrusion detection engine's connection to the reconciler failed",
        explanation: "The engine answers the reconciler on one connection for \
                      as long as it serves. Waiting on it failed, it could \
                      not be read or written, or the reconciler sent a \
                      second message where its one call stands; the entry \
                      says which. The engine ends: the networks are not \
                      watched until the reconciler starts it again.",
        remedy: "Read the reconciler's entries of the same moment; the \
                 reconciler starts the engine again on its next turn.",
        finding: None,
    };
    /// The reconciler no longer reads the engine's answers, and the engine
    /// ends.
    INTRUSION_DETECTION_UNREAD = {
        id: "intrusion-detection-unread",
        message_id: 0x427c_c983_0aaa_aca9_bcc0_9f1a_8a68_d05d,
        kind: Operational,
        category: Security,
        title: "The reconciler reads no more of what the intrusion detection engine answers",
        explanation: "The engine holds a bounded amount of answers the \
                      reconciler has not read yet. More was waiting than \
                      that bound, so the reconciler reads no more, and the \
                      engine ends rather than hold its answers without \
                      bound: the networks are not watched until the \
                      reconciler starts it again.",
        remedy: "Read the reconciler's entries of the same moment: a \
                 reconciler that stopped reading is stuck or overloaded.",
        finding: None,
    };
    /// The kernel's counts of a capture socket could not be taken; the
    /// engine serves on.
    INTRUSION_DETECTION_COUNTS_UNTAKEN = {
        id: "intrusion-detection-counts-untaken",
        message_id: 0xf8b2_7672_7606_72e9_035b_32de_f486_9bac,
        kind: Operational,
        category: Reliability,
        title: "The intrusion detection engine could not take the kernel's counts",
        explanation: "Each second the engine takes the kernel's counts of \
                      every capture socket -- the frames it handed and those \
                      it lost -- and answers them to the reconciler. They \
                      could not be taken, for the reason the entry gives; \
                      the engine serves on, and the counts it answers miss \
                      that second's.",
        remedy: "Nothing, where it is said once. Said every second, the \
                 kernel refuses the call: report the entry.",
        finding: None,
    };
    /// A capture socket could not be read in one turn; the engine reads the
    /// others on.
    INTRUSION_DETECTION_SOCKET_UNREAD = {
        id: "intrusion-detection-socket-unread",
        message_id: 0xf0fe_aeef_70b5_f001_0d48_b283_211a_9fef,
        kind: Operational,
        category: Reliability,
        title: "The intrusion detection engine could not read a capture socket",
        explanation: "The engine reads every network's frames from its \
                      capture socket in turn. One could not be read, for the \
                      reason the entry gives -- a network's card gone down \
                      is the most common -- and the engine reads the other \
                      networks on, and that one again at its next turn.",
        remedy: "Where the network's card went down, nothing: its frames are \
                 read again once it is up. Otherwise read the network's \
                 entries of the same moment.",
        finding: None,
    };
}

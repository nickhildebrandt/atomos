// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos's own D-Bus broker (decision 0228): its launcher,
//! `atomos-bus-launch`, which the bus's unit runs for its socket, and the
//! broker, `atomos-bus`, which the launcher starts. Both say their entries
//! as text on the one stream the unit hands the launcher -- the broker's
//! standard error is its launcher's -- each entry one write, so that no
//! line of the other's comes between its parts; journald files both under
//! the launcher's unit.

use super::declaration::messages;

messages! {
    /// The launcher or the broker was started otherwise than by what
    /// starts it, and ended at once.
    BUS_STARTED_WRONGLY = {
        id: "bus-started-wrongly",
        message_id: 0xd001_a671_02d7_4e67_8513_2a80_45a4_77d4,
        kind: Operational,
        category: Build,
        title: "The bus's launcher or broker was started wrongly",
        explanation: "The launcher is started by the bus's unit, with the \
                      bus it serves as its arguments and the socket systemd \
                      hands it; the broker is started by its launcher alone, \
                      handed its controller at descriptor 3. One of them was \
                      started otherwise -- an argument it does not know, no \
                      socket from systemd, no controller -- and ended at once \
                      with status 64. The entry says what was missing.",
        remedy: "Where a unit of the image started it so, the image's unit \
                 and the program disagree, a fault of the version: report \
                 it. Where a person started it by hand, nothing.",
        finding: None,
    };

    /// The machine's processes are hidden from the launcher, which judges
    /// each connection by its process's unit.
    BUS_PROCESSES_HIDDEN = {
        id: "bus-processes-hidden",
        message_id: 0x4369_0ab7_7ef1_4de9_b524_778b_bb65_5e1f,
        kind: Operational,
        category: Reliability,
        title: "The machine's processes are hidden from the bus's launcher",
        explanation: "The launcher reads the unit of every connection's \
                      process, any user's, from /proc/<pid>/cgroup, and could \
                      not read even the service manager's: /proc is mounted \
                      with hidepid= or its unit sets ProtectProc=. It would \
                      refuse every other user's connection, and serves no \
                      bus: it ended with status 78.",
        remedy: "The launcher's unit keeps the machine's processes visible, \
                 as the image writes it: install the image as its build made \
                 it, or remove what hides /proc from it.",
        finding: None,
    };

    /// The broker could not be started or told the bus it serves.
    BUS_NOT_STARTED = {
        id: "bus-not-started",
        message_id: 0x296c_cede_7db7_4c59_9474_9d2d_7d9b_a833,
        kind: Operational,
        category: Reliability,
        title: "The bus could not be started",
        explanation: "The launcher could not start its broker confined, or \
                      could not tell it the bus to serve -- its listening \
                      socket, its identifier and its policy --, or the broker \
                      could not take what it was told. The bus is not served, \
                      and its unit starts it again. The entry says why.",
        remedy: "Read why: a broker's program missing or not executable is a \
                 fault of the image; a policy that does not compile names the \
                 file that is wrong. Mend that; the unit starts the bus \
                 again.",
        finding: None,
    };

    /// The bus is served by its broker.
    BUS_SERVED = {
        id: "bus-served",
        message_id: 0xe8ff_8346_0146_4649_a8cf_9bdc_e201_e656,
        kind: Information,
        category: Build,
        title: "The bus is served by its broker",
        explanation: "The launcher started its broker confined and told it \
                      the bus, the system's or a person's, and how its \
                      connections are monitored: the bus is served from now \
                      on, each connection judged by its unit before it is \
                      greeted.",
        remedy: "Nothing: the entry marks the bus's start.",
        finding: None,
    };

    /// The bus stopped as asked: its launcher was stopped, or the broker's
    /// launcher ended.
    BUS_STOPPED = {
        id: "bus-stopped",
        message_id: 0x4222_3ce6_827e_4b6b_a926_2df2_d880_5da3,
        kind: Operational,
        category: Reliability,
        title: "The bus stopped",
        explanation: "The bus's unit was stopped and its launcher ended the \
                      broker with it, or the broker saw its launcher end and \
                      ended too: the launcher and the broker are one program \
                      in two processes, which live and end together.",
        remedy: "Nothing, where the bus was stopped on purpose. Where it was \
                 not, the entries just before this one say what ended the \
                 launcher.",
        finding: None,
    };

    /// The broker ended while the launcher served the bus.
    BUS_BROKER_ENDED = {
        id: "bus-broker-ended",
        message_id: 0xac8e_4237_0a8f_4d93_baff_f584_3ef8_c999,
        kind: Operational,
        category: Reliability,
        title: "The bus's broker ended",
        explanation: "The broker's process ended while it served the bus -- \
                      it failed, or was killed -- and the launcher ended with \
                      status 70, so that the bus's unit starts the bus again. \
                      Every connection to the bus was lost with it. The entry \
                      says how the broker ended.",
        remedy: "Read the broker's entries just before this one: the first \
                 says what failed. A broker killed by a signal of its own \
                 filter (SIGSYS) called what its confinement refuses, a \
                 fault of the version: report it.",
        finding: None,
    };

    /// The broker's loop failed, and the bus stopped.
    BUS_LOOP_FAILED = {
        id: "bus-loop-failed",
        message_id: 0x0e6c_4e78_6b07_4216_b09b_1663_1029_31b8,
        kind: Operational,
        category: Reliability,
        title: "The bus's loop failed",
        explanation: "The loop that serves the bus's connections failed: \
                      the kernel refused the wait on its sockets, or the \
                      listening socket said it is none. The broker ended, its \
                      launcher with it, for the unit to start the bus again. \
                      The entry says what the kernel answered.",
        remedy: "Read what the kernel answered: a limit of the process's \
                 descriptors or memory reached points to the machine's \
                 load; anything else is a fault of the version: report it.",
        finding: None,
    };

    /// The broker and its launcher could not talk over their controller.
    BUS_CONTROLLER_FAILED = {
        id: "bus-controller-failed",
        message_id: 0xcf6c_edde_d793_4820_9826_1ddd_1c89_a1b7,
        kind: Operational,
        category: Reliability,
        title: "The bus's broker and its launcher could not talk",
        explanation: "The broker and its launcher talk over one socket pair, \
                      their controller, by a fixed set of messages. One of \
                      them could not write to it, read a message of no kind \
                      the set has, or was told the bus a second time; the \
                      two are one program, so the one that saw it ended, and \
                      the other with it. The entry says which and why.",
        remedy: "The two are built from one source and never disagree: a \
                 message of no kind of the set is a fault of the version, \
                 report it. One that could not be written points to the \
                 other process ending first: read its entries before this \
                 one.",
        finding: None,
    };

    /// The bus refused a call for access.
    BUS_CALL_REFUSED = {
        id: "bus-call-refused",
        message_id: 0x2826_b2a3_a6a5_46ab_a382_0b81_51cb_f71c,
        kind: Operational,
        category: Security,
        title: "The bus refused a call for access",
        explanation: "A connection to the bus asked for something its policy \
                      does not grant it -- to own a name, to send to one, to \
                      receive -- and the bus answered AccessDenied. The entry \
                      names the connection by its unique name, its unit as \
                      the launcher judged it and its user, and says what it \
                      was refused and why; it is said before the answer is \
                      written, so that a client told no finds it said.",
        remedy: "Nothing, where the refusal was meant. Where a program of \
                 the image is refused what it needs, the bus's policy and \
                 the program disagree: the unit the entry names is the one \
                 whose policy file is wrong.",
        finding: None,
    };

    /// The bus ended a connection.
    BUS_CONNECTION_ENDED = {
        id: "bus-connection-ended",
        message_id: 0xc825_33c4_bb32_4b18_a418_b500_cb5c_a44d,
        kind: Operational,
        category: Reliability,
        title: "The bus ended a connection",
        explanation: "The bus ended one connection, alone, never the bus: it \
                      broke the protocol, sent more than its share, was not \
                      judged in time, or its process could not be named. The \
                      entry names the connection, its unit and its user, and \
                      why it was ended.",
        remedy: "Nothing, where the client was faulty or hostile. Where a \
                 program of the image is ended again and again, read why: \
                 one not judged in time points to the launcher's load.",
        finding: None,
    };

    /// The bus let a connection go for how it was closed, the client's own
    /// hang-up aside.
    BUS_CONNECTION_CLOSED = {
        id: "bus-connection-closed",
        message_id: 0xc222_604e_4ed1_4589_a35f_8c22_b303_84b9,
        kind: Operational,
        category: Reliability,
        title: "The bus closed a connection",
        explanation: "The bus closed one connection, alone, never the bus, \
                      because a read or a write of it failed: the client shut \
                      its reading while the bus had something to write it, \
                      a write or a read failed with the error the entry \
                      names, or what it passed was cut. The entry names the \
                      connection, its unit and its user, and why; it is said \
                      before the connection's socket is closed, so that a \
                      client that finds its connection closed finds the \
                      reason said. A client's own hang-up is said by nobody.",
        remedy: "Nothing, where the client went away or stopped reading on \
                 purpose. Where a program of the image is let go again and \
                 again, read why: an error the entry names other than a \
                 broken pipe points to the kernel's limits of the bus or of \
                 the client's user.",
        finding: None,
    };

    /// The bus refused a connection its user had no room for.
    BUS_CONNECTION_REFUSED = {
        id: "bus-connection-refused",
        message_id: 0xc910_14c4_0910_43c6_adcb_c6a5_149c_9b30,
        kind: Operational,
        category: Security,
        title: "The bus refused a connection",
        explanation: "The bus refused one connection as it came, alone, never \
                      the bus: its user held as many connections as one user \
                      may, or its share of the bus's descriptors left no room \
                      for the connection's own, or the bus had no descriptor \
                      left for the process at its other end, or who is at \
                      its other end could not be read. The entry names the \
                      user and what it held, or why.",
        remedy: "Nothing, where a program opens connections without end. \
                 Where a person's programs are refused again and again, \
                 read which of them holds the connections.",
        finding: None,
    };

    /// A name the bus may start was asked for, and its unit is started.
    BUS_NAME_STARTING = {
        id: "bus-name-starting",
        message_id: 0xaa74_4a8b_426e_4667_bcba_86a3_3c66_07a8,
        kind: Information,
        category: Build,
        title: "A name of the bus is started by its unit",
        explanation: "A call waited for a name nobody owned that the bus may \
                      start, and the launcher asked the service manager to \
                      start the unit its service file names. What waits for \
                      the name waits for its owner.",
        remedy: "Nothing: the entry marks a start.",
        finding: None,
    };

    /// The unit of a name the bus may start started.
    BUS_NAME_STARTED = {
        id: "bus-name-started",
        message_id: 0xa3dc_c8b6_9d32_493a_a600_c47a_725a_1777,
        kind: Information,
        category: Build,
        title: "The unit that owns a name of the bus started",
        explanation: "The unit the launcher started for a name ran to its \
                      start; what waited for the name waits on for its owner \
                      to take it.",
        remedy: "Nothing: the entry marks a start. Where the name's owner \
                 never comes, the unit's own entries say why.",
        finding: None,
    };

    /// A name the bus may start could not be started.
    BUS_NAME_NOT_STARTED = {
        id: "bus-name-not-started",
        message_id: 0xcc69_d2f7_f961_42f5_a632_e20f_2bef_3c0e,
        kind: Operational,
        category: Reliability,
        title: "A name of the bus could not be started",
        explanation: "The launcher asked the service manager to start the \
                      unit a name's service file names, and the start failed: \
                      every call that waited for the name is refused with the \
                      error the entry says.",
        remedy: "Read the unit's own entries: the error names a unit that \
                 does not exist, one that failed, or one refused. A service \
                 file that names a unit the image lacks is a fault of the \
                 package that ships it.",
        finding: None,
    };

    /// What compiling the names the bus may start left out.
    BUS_NAMES_LEFT_OUT = {
        id: "bus-names-left-out",
        message_id: 0xaeb0_2591_7961_430a_850b_4578_e74a_004a,
        kind: Operational,
        category: Reliability,
        title: "A name the bus may start was left out",
        explanation: "The launcher reads the service files of the names the \
                      bus may start as it starts and as its policy is \
                      compiled again. One was left out -- it does not read, \
                      names no unit, or is one more than the most the bus \
                      starts -- or the directory could not be read at all, \
                      and the bus starts no name. Each entry says which and \
                      why; said again only where it changed.",
        remedy: "Mend or remove the service file the entry names: a file the \
                 image ships is a fault of its package; one a person added is \
                 theirs to mend.",
        finding: None,
    };

    /// The bus's policy was compiled again and handed to the broker.
    BUS_POLICY_COMPILED_AGAIN = {
        id: "bus-policy-compiled-again",
        message_id: 0x82b0_3239_7998_421f_8871_09dd_f404_9470,
        kind: Operational,
        category: Security,
        title: "The bus's policy was compiled again",
        explanation: "A caller asked the bus to read its configuration again \
                      (ReloadConfig, or SIGHUP to the launcher), and the \
                      launcher compiled the policy and the names the bus may \
                      start again and handed them to the broker. The entry \
                      says who asked.",
        remedy: "Nothing: the entry marks a reload.",
        finding: None,
    };

    /// A rule of the bus's configuration was read and set aside.
    BUS_POLICY_SET_ASIDE = {
        id: "bus-policy-set-aside",
        message_id: 0x487e_c307_14f7_40d8_8244_4aeb_1534_3cce,
        kind: Operational,
        category: Security,
        title: "A rule of the bus's configuration was set aside",
        explanation: "The launcher compiles the bus's policy from its \
                      configuration files as it starts and as it is asked to \
                      read them again. A rule it read does not hold on this \
                      machine and was set aside: a `<limit>`, as a \
                      connection's budget is its bus's kind's (decision 0240), \
                      or the `<policy>` of a user or a group the machine does \
                      not have. The entry names the file, the line and the \
                      rule; the rest of the policy holds.",
        remedy: "Nothing, where the rule is a package's and its user or group \
                 is not installed. Remove a rule of your own that the entry \
                 names.",
        finding: None,
    };

    /// The bus's policy, compiled again, did not compile, and the bus kept
    /// the one it had.
    BUS_POLICY_NOT_TAKEN = {
        id: "bus-policy-not-taken",
        message_id: 0x58a3_8800_43ed_4b8a_8c97_22e7_6e93_a43d,
        kind: Operational,
        category: Security,
        title: "The bus's policy, compiled again, was not taken",
        explanation: "A caller asked the bus to read its configuration again, \
                      and the policy did not compile, for the reason the entry \
                      says. The bus keeps the policy it had, and the caller is \
                      told so.",
        remedy: "Mend the configuration file the entry names, and ask again.",
        finding: None,
    };
}

// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-instance-listener, the node's listener of the
//! instance channel (decision 0374).

use super::declaration::messages;

messages! {
    /// Given arguments it does not take.
    INSTANCE_LISTENER_MISUSED = {
        id: "instance-listener-misused",
        message_id: 0xccf3_4df3_49ae_4466_b1e6_b0f7_cbcc_a891,
        kind: Operational,
        category: Build,
        title: "The instance channel's listener was given arguments it does not take, and ended",
        explanation: "The node's listener of the instance channel takes no \
                      argument but `--version`; its unit starts it with \
                      none. It was given others -- the entry names them -- \
                      and ended with the status of a misuse before it took \
                      its socket.",
        remedy: "Start it as its unit does, by its socket. Where its unit \
                 gave the arguments, the unit is not atomos's as shipped: \
                 report the entry.",
        finding: None,
    };

    /// Handed no one socket by systemd.
    INSTANCE_LISTENER_NOT_HANDED = {
        id: "instance-listener-not-handed",
        message_id: 0x1c42_a99c_5442_43ad_8b82_0d0a_bf45_0cf3,
        kind: Operational,
        category: Build,
        title: "The instance channel's listener was handed no one socket, and ended",
        explanation: "The node's listener of the instance channel is \
                      started by its one vsock socket alone, which systemd \
                      hands it (`LISTEN_FDS`, `LISTEN_PID`). It was handed \
                      none, or more than one, or a socket meant for \
                      another process, and ended without listening: no \
                      virtual machine instance of the node reaches the \
                      node's issuer until it is started again by its \
                      socket.",
        remedy: "Start its socket unit, not the service: systemd then \
                 starts the service with the socket. Where the socket unit \
                 was changed to hand more than one, the unit is not \
                 atomos's as shipped: report the entry.",
        finding: None,
    };

    /// Its socket accepts no more.
    INSTANCE_SOCKET_FAILED = {
        id: "instance-socket-failed",
        message_id: 0xc3a3_51ba_0c8a_40de_91d3_d152_5408_b00e,
        kind: Operational,
        category: Reliability,
        title: "The instance channel's socket accepts no connection any more, and the listener ended",
        explanation: "The vsock socket systemd handed the node's listener \
                      of the instance channel accepts no connection any \
                      more -- it was shut, or the kernel says it listens no \
                      more; the entry says which --, and the listener \
                      ended. A failure to accept one connection, for want \
                      of a descriptor or of memory, is no such thing: the \
                      listener waits it out and goes on. Its socket unit \
                      starts it again with the next connection an instance \
                      makes.",
        remedy: "Read the entries just before this one for what shut the \
                 socket or what the kernel answered. Where it ends again at \
                 once, see that the vhost-vsock module is loaded and the \
                 host's context ID is the one the kernel gave.",
        finding: None,
    };

    /// Its socket could not be watched again at once.
    INSTANCE_SOCKET_NOT_WATCHED = {
        id: "instance-socket-not-watched",
        message_id: 0x39de_d3e1_dfa1_41b7_aa6b_c1aa_c1f6_15a1,
        kind: Operational,
        category: Reliability,
        title: "The instance channel's socket could not be watched again at once",
        explanation: "The node's listener of the instance channel pauses \
                      its socket after a failure to accept, ends the pause \
                      early once a connection closed, and begins one where \
                      a connection could not be served for want of a \
                      descriptor -- each by watching the socket anew. The \
                      kernel refused that -- the entry says what it \
                      answered --: the socket keeps the state it had, a \
                      pause that runs ending at its own time, a second at \
                      the most. The listener goes on.",
        remedy: "Nothing, where it is said once. Where it is said again \
                 and again, read what the kernel answered: it is the \
                 process's or the machine's want of memory.",
        finding: None,
    };

    /// Its loop could not be made, or failed.
    INSTANCE_LISTENER_FAILED = {
        id: "instance-listener-failed",
        message_id: 0x86c3_3de8_645f_4302_9275_8f43_25ce_81bf,
        kind: Operational,
        category: Reliability,
        title: "The instance channel's listener could not make or keep its loop, and ended",
        explanation: "The node's listener of the instance channel waits on \
                      its socket and every exchange in one loop. The kernel \
                      refused what the loop needs -- the entry says what, \
                      and what the kernel answered: the socket made not to \
                      wait, the loop's descriptors, the randomness its \
                      count of the instances' connections is keyed by, or a \
                      wait of the loop's -- and the listener ended. Its \
                      socket unit starts it again with the next connection \
                      an instance makes.",
        remedy: "Read what the kernel answered: where it is the process's \
                 or the machine's limit of descriptors or of memory, see \
                 what holds them. Otherwise report the entry.",
        finding: None,
    };

    /// A connection of no instance.
    INSTANCE_CONNECTION_REFUSED = {
        id: "instance-connection-refused",
        message_id: 0x76e8_0bff_c192_4923_a520_6417_9677_9aae,
        kind: Operational,
        category: Security,
        title: "A connection to the instance channel was refused, for it named no instance",
        explanation: "A connection reached the node's listener of the \
                      instance channel that the host's kernel does not \
                      attribute to a virtual machine instance: its peer \
                      has no vsock address, or names the host or a \
                      reserved context ID -- the entry says which. The \
                      listener answers instances alone, so the connection \
                      was closed unanswered; the listener goes on.",
        remedy: "Nothing, where no program of the host was meant to ask. \
                 Where one was, it asks the issuer itself over its Varlink \
                 interface, not over the instance channel.",
        finding: None,
    };

    /// An instance's connection over the bound.
    INSTANCE_CONNECTION_LIMITED = {
        id: "instance-connection-limited",
        message_id: 0xe777_b7d9_e942_4761_a513_817c_b075_02d2,
        kind: Operational,
        category: Security,
        title: "An instance's connection to the instance channel was refused, over its bound",
        explanation: "A virtual machine instance connected to the node's \
                      listener of the instance channel while it was counted \
                      at its bound of one connection answered at once -- it \
                      had one answered already, or, rarely, other \
                      instances' connections were counted with it, for the \
                      count is a keyed table of counters, not a list -- or \
                      while the listener answered as many as it answers at \
                      once; the entry names the instance by its context ID. \
                      The connection was closed unanswered; every other goes \
                      on.",
        remedy: "Nothing, where the instance asks again once an exchange \
                 ended. Where one instance is refused over and over, its \
                 guest program connects more than once: report it.",
        finding: None,
    };

    /// An instance's exchange over the instance channel ended
    INSTANCE_EXCHANGE_ENDED = {
        id: "instance-exchange-ended",
        message_id: 0xaa24_788a_040d_4f25_ba10_89b3_4487_ff17,
        kind: Operational,
        category: Reliability,
        title: "An instance's exchange over the instance channel ended",
        explanation: "A virtual machine instance's exchange with the \
                      node's issuer over the instance channel ended as the \
                      entry says: its request was read, asked of the \
                      issuer and the answer sent back, or the instance \
                      closed its connection.",
        remedy: "Nothing.",
        finding: None,
    };

    /// An exchange that ended early.
    INSTANCE_EXCHANGE_ENDED_EARLY = {
        id: "instance-exchange-ended-early",
        message_id: 0x8360_6f58_b265_4e63_b6ac_60be_488c_8ad2,
        kind: Operational,
        category: Reliability,
        title: "An instance's exchange over the instance channel ended before its answer",
        explanation: "A virtual machine instance's exchange with the \
                      node's issuer over the instance channel ended before \
                      an answer was sent back -- the entry says why: the \
                      instance sent no request, or one that is no frame of \
                      the channel, or its connection or the issuer's \
                      failed, or the exchange passed its deadline. The \
                      instance was not answered; the listener goes on.",
        remedy: "Where the instance sent no frame of the channel, its \
                 guest program is not atomos's or not of this version: \
                 update the instance's image. Otherwise, the instance asks \
                 again.",
        finding: None,
    };

    /// The issuer was not reached.
    INSTANCE_ISSUER_NOT_REACHED = {
        id: "instance-issuer-not-reached",
        message_id: 0xd25a_e104_8845_4078_98c0_2d9e_c220_b1be,
        kind: Operational,
        category: Reliability,
        title: "An instance was not answered, for the node's issuer was not reached",
        explanation: "A virtual machine instance asked over the instance \
                      channel, and the node's listener could not reach the \
                      node's issuer over its Varlink socket -- the entry \
                      names the socket and what the kernel answered. The \
                      instance was not answered.",
        remedy: "See that the node's issuer runs: read its entries, and \
                 start its unit where it stopped.",
        finding: None,
    };
}

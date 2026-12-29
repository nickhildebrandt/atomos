// SPDX-License-Identifier: Apache-2.0

//! The messages of `atomos-firewall`, the kernel owner of the packet filter
//! (roadmap M21.59, decision 0450): the table taken on the owner's socket,
//! kept across a restart in systemd's file-descriptor store; each change a
//! caller asked, held or refused, with the caller's uid; and each way the
//! kernel's packet filter differs from the build's declaration, said as it
//! is found and once more as it ends.

use super::declaration::messages;

messages! {
    /// The firewall's owner could not start, or could not go on, and ended.
    FIREWALL_NOT_SERVING = {
        id: "firewall-not-serving",
        message_id: 0xe972_48da_28e7_4250_bbeb_752c_7680_28f7,
        kind: Operational,
        category: Security,
        title: "The firewall's owner could not serve, and ended",
        explanation: "atomos-firewall, the one program whose socket the kernel lets change the \
                      table of atomos, ended with status 1: the build's declaration could not be \
                      read, the table could not be taken -- another socket owns it, which the \
                      entry names by its port, or the kernel holds it otherwise than declared --, \
                      the socket systemd hands it was not there, or its loop failed. The entry \
                      says which, with every cause under it. Until it serves, no program's \
                      request for a set's elements is held; the table and its elements stay as \
                      they are, owned by no socket where none is kept.",
        remedy: "Where another socket owns the table, find the process that holds it -- `ss \
                 --netlink` names the port -- and end it: the table is then an orphan, which \
                 the owner's next start adopts with its elements. A declaration that does not \
                 read is a fault of the image as built: install the image again from its \
                 build, and report it where it persists.",
        finding: None,
    };

    /// The firewall's owner took the table.
    FIREWALL_TAKEN = {
        id: "firewall-taken",
        message_id: 0xae5f_2fa1_ce41_4846_bfb7_0101_8902_c10a,
        kind: Information,
        category: Build,
        title: "The firewall's owner took the table",
        explanation: "atomos-firewall declared the table of atomos owned by its socket and \
                      persistent, with every set the build declares, in one transaction, and \
                      read it back as declared. The entry says the table, the socket's netlink \
                      port, and whether the socket is the one systemd kept across the owner's \
                      restart -- the table was owned throughout where that socket owned it as \
                      the owner started -- or a new one, which created the table or adopted it \
                      as an orphan with its elements.",
        remedy: "Nothing: the kernel refuses every change of the table from any other socket \
                 while the owner's is open.",
        finding: None,
    };

    /// The firewall's owner could not hand its socket to systemd to keep.
    FIREWALL_SOCKET_NOT_KEPT = {
        id: "firewall-socket-not-kept",
        message_id: 0x988c_993e_ed63_43da_bdc0_ce14_da29_9c49,
        kind: Operational,
        category: Reliability,
        title: "The firewall's owner could not have its socket kept",
        explanation: "atomos-firewall handed its socket, which owns the table, to systemd's \
                      file-descriptor store, and systemd did not take it, or no store was there \
                      to take it. The table is owned while the owner runs; between its end and \
                      its next start it is an orphan, which any process with CAP_NET_ADMIN may \
                      change or adopt, and `nft flush ruleset` deletes. The entry says why.",
        remedy: "The owner's unit keeps one descriptor (FileDescriptorStoreMax=1): a unit \
                 changed by hand to keep none is a fault, mended by installing the image \
                 again. Report it where it persists.",
        finding: None,
    };

    /// A caller's change of a set is held by the kernel.
    FIREWALL_CHANGE_HELD = {
        id: "firewall-change-held",
        message_id: 0x6d48_b04f_076c_463a_9703_dbc1_70e1_5189,
        kind: Information,
        category: Build,
        title: "A caller's change of a firewall's set is held",
        explanation: "A program whose user the build declares a writer of a set asked \
                      atomos-firewall to add elements to it or take elements from it; the \
                      change was committed as one transaction and the set's elements read back \
                      hold it. The entry names the set, the caller's uid and how many elements \
                      were added and taken away.",
        remedy: "Nothing: the set holds what its writer asked.",
        finding: None,
    };

    /// A caller's change of a set was refused.
    FIREWALL_CHANGE_REFUSED = {
        id: "firewall-change-refused",
        message_id: 0x9892_e037_5db8_4777_a7fa_1b05_9ec3_5879,
        kind: Operational,
        category: Security,
        title: "A caller's change of a firewall's set was refused",
        explanation: "A program asked atomos-firewall to change a set's elements, and was \
                      refused: its user writes no set or not that one, the build declares no \
                      such set, an element says no value of the set's key or asks for a timeout \
                      the set does not take, or the kernel did not take the change or did not \
                      hold it when it was read back. The entry names the caller's uid and why; \
                      the caller is told the same. Nothing of a refused change is in the set. \
                      A user's refusals are counted across all its connections and said at \
                      its first, second, fourth refusal and on, each entry with the count so \
                      far, so that no caller, however often it connects again, outnumbers the \
                      owner's own entries within the journal's limit of the unit's lines; an \
                      owner's own failure is said each time.",
        remedy: "A refusal of the kernel's names its errno: a full set (ENFILE) holds its \
                 declared size, and takes elements again as others time out or are taken \
                 away. A caller refused who should be served is a fault of the build's \
                 declaration and the image's accounts: report it.",
        finding: None,
    };

    /// The kernel's packet filter differs from the build's declaration.
    FIREWALL_DRIFT = {
        id: "firewall-drift",
        message_id: 0xb363_0480_21a5_4691_919d_c0e1_f06d_da15,
        kind: Operational,
        category: Security,
        title: "The packet filter differs from the build's declaration",
        explanation: "atomos-firewall read the kernel's packet filter back -- at its start and \
                      at each change of a table or a set the kernel announced, whoever made it \
                      -- and found it differs from what the build declares: the declared table \
                      not there, not owned by the owner's socket and persistent, or dormant; a \
                      declared set missing or declared otherwise; a set or a table no one \
                      declared, made by another program with CAP_NET_ADMIN, with its owner's \
                      port where a socket owns it. The entry says each difference once, as it is \
                      found; firewall-drift-ended says when it is gone. An entry at the error \
                      level says that the packet filter could not be read back at all.",
        remedy: "A table or a set no one declared was made by a program of the machine with \
                 CAP_NET_ADMIN: find it by its owner's port (`ss --netlink`) or by the \
                 table's name, and remove the program, or declare what it needs in the \
                 configuration. The declared table otherwise than declared is a fault of the \
                 kernel or of the image: report it with the entry.",
        finding: None,
    };

    /// A difference of the packet filter from the declaration is gone.
    FIREWALL_DRIFT_ENDED = {
        id: "firewall-drift-ended",
        message_id: 0xaeff_af2f_cb81_4dfd_b048_7b52_8c14_f145,
        kind: Information,
        category: Build,
        title: "A difference of the packet filter from the declaration is gone",
        explanation: "A difference atomos-firewall said with firewall-drift is no longer \
                      there when the kernel's packet filter was read back again: a table or a \
                      set no one declared was taken away, or the declared one is as declared \
                      again. The entry says which.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A writer the build names has no account on the image.
    FIREWALL_WRITER_ABSENT = {
        id: "firewall-writer-absent",
        message_id: 0x8d74_b731_a994_4cf6_8827_0305_e94f_239b,
        kind: Operational,
        category: Reliability,
        title: "A writer of a firewall's set has no account on the image",
        explanation: "The build's declaration names an account whose programs may ask for a \
                      set's elements, and the image's /etc/passwd has no such account. It \
                      writes nothing; the set's other writers are served. The entry names the \
                      account and the set.",
        remedy: "An image whose module lays the program but not its account is a fault of \
                 the version: report it with the entry.",
        finding: None,
    };

    /// A connection to the firewall's owner was ended or not served.
    FIREWALL_CONNECTION_ENDED = {
        id: "firewall-connection-ended",
        message_id: 0x86dc_95bc_8e8f_41fb_8ec6_d49d_b7a6_5293,
        kind: Information,
        category: Build,
        title: "A connection to the firewall's owner was ended",
        explanation: "atomos-firewall ended a connection to its socket, or did not serve one: \
                      its peer sent what is no call of the interface, a message longer than the \
                      owner reads, or descriptors; its socket failed; or the kernel could not \
                      say who connected. The entry names the caller's uid where it is known, and \
                      why. The owner's other connections are served as before.",
        remedy: "A program of the image ended so has a fault of its own: report it with the \
                 entry. Another program is refused rightly.",
        finding: None,
    };

    /// The firewall's owner stopped.
    FIREWALL_STOPPING = {
        id: "firewall-stopping",
        message_id: 0x846d_ab42_abba_42bd_9ef0_be26_f974_7285,
        kind: Information,
        category: Build,
        title: "The firewall's owner stopped",
        explanation: "atomos-firewall ended as systemd asked it to stop. The entry says whether \
                      the socket that owns the table was handed to systemd's file-descriptor \
                      store under `netlink`; systemd answers no hand-over, and keeps the socket \
                      only where the owner's unit lets it (FileDescriptorStoreMax=1, \
                      FileDescriptorStorePreserve=yes). Kept, the table stays owned and \
                      unchanged until the owner starts again and takes it on the same socket; \
                      otherwise it is an orphan meanwhile. No request for a set's elements is \
                      held until the next start.",
        remedy: "Nothing: systemd starts the owner again for its next caller, or at the next \
                 boot.",
        finding: None,
    };
}

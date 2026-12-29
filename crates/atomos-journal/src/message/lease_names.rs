// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-lease-names, which keeps the names of the
//! clients a machine hands addresses out to (decision 0076): what it says
//! of a client that asked for a name it is not given, and how its
//! following of the leases and its telling of the resolver go.

use super::declaration::messages;

messages! {
    /// A client of a network this machine hands addresses out on asked DHCP
    /// for a name it may not have, and its lease was named nothing (decision
    /// 0076): said once by `atomos-lease-names` for as long as it asks.
    LEASE_NAME_REFUSED = {
        id: "lease-name-refused",
        message_id: 0xde4a_8ce0_c49f_4e2c_92cc_df02_eb38_600d,
        kind: Operational,
        category: Security,
        title: "A lease refused the name its client asked for",
        explanation: "A client asked this machine's DHCP server for a name, and \
                      its address is answered by no name: the name is one no \
                      client is given (wpad, isatap, localhost), one the network \
                      publishes already, the name of a machine of the project \
                      that its file binds to another hardware address or to \
                      none, or one another lease holds while that lease lasts. \
                      ATOMOS_LEASE_NAME names the name, ATOMOS_HARDWARE the \
                      hardware address that asked, ATOMOS_ADDRESS the address \
                      it was leased and ATOMOS_REASON why: never, published, \
                      reserved or held. It is said once, and again only after \
                      the client stopped asking and came back.",
        remedy: "Nothing, where the client is not the one the name belongs to: \
                 the name stays its owner's. Where it is, give the machine \
                 another name, or its hardware address in the project's file \
                 of machines; a name held by another lease is free once that \
                 lease ends.",
        finding: None,
    };

    /// What the program told the resolver before its start, unread.
    LEASE_NAMES_TOLD_FORGOTTEN = {
        id: "lease-names-told-forgotten",
        message_id: 0x3d72_dfa4_b3ad_4f0f_aa82_06b3_9542_5531,
        kind: Operational,
        category: Reliability,
        title: "What the lease names told before is taken for nothing",
        explanation: "atomos-lease-names keeps what it told the resolver, so that at its \
                      next start it takes back only what it told. That record did not \
                      read, which the entry says why, so the program starts as if it had \
                      told nothing: the resolver is told every name again whole.",
        remedy: "Nothing: the next record is written anew.",
        finding: None,
    };

    /// The leases or systemd's signals can no longer be followed.
    LEASE_NAMES_NOT_FOLLOWED = {
        id: "lease-names-not-followed",
        message_id: 0xde83_08e0_d209_4692_b4b9_6ec7_ceb5_95f2,
        kind: Operational,
        category: Reliability,
        title: "The leases can no longer be followed",
        explanation: "atomos-lease-names could not read Kea's leases, or wait for them or \
                      for systemd's signals, as the entry says; it ends, and its unit \
                      starts it again. Meanwhile the resolver keeps the names it was told \
                      last.",
        remedy: "Where it lasts, see why in the entry: Kea's lease directory missing or \
                 refused points to the DHCP server's own unit.",
        finding: None,
    };

    /// The resolver could not be told the names.
    LEASE_NAMES_RESOLVER_NOT_TOLD = {
        id: "lease-names-resolver-not-told",
        message_id: 0x5440_aef1_1f5a_4939_9507_9613_3a3e_8f8d,
        kind: Operational,
        category: Reliability,
        title: "The resolver could not be told the lease names",
        explanation: "atomos-lease-names could not tell Unbound the names of the leases \
                      over its control socket, as the entry says; it ends, and its unit \
                      starts it again, telling the resolver every name whole.",
        remedy: "Where it lasts, see Unbound's own entries: its control socket must \
                 answer.",
        finding: None,
    };

    /// What the program told, not kept for its next start.
    LEASE_NAMES_NOT_KEPT = {
        id: "lease-names-not-kept",
        message_id: 0xf949_b625_75f8_435b_80ba_2a97_cc7e_8908,
        kind: Operational,
        category: Reliability,
        title: "What the lease names told is not kept",
        explanation: "atomos-lease-names could not write what it told the resolver into \
                      its state, as the entry says. It serves on; at its next start it \
                      tells the resolver every name whole.",
        remedy: "See why in the entry: the service's state directory full or refused \
                 points to the machine's disk.",
        finding: None,
    };

    /// The resolver answers the leases' names.
    LEASE_NAMES_ANSWERED = {
        id: "lease-names-answered",
        message_id: 0x6ddd_d76e_60fb_429a_871e_1198_2c0e_0925,
        kind: Information,
        category: Build,
        title: "The resolver answers the lease names",
        explanation: "atomos-lease-names told the resolver the names of the leases at its \
                      start, and the resolver answers them; the entry says how many.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A network's file of names that does not read.
    LEASE_NAMES_NETWORK_UNREAD = {
        id: "lease-names-network-unread",
        message_id: 0x7bde_1cd4_11b5_42aa_8d4c_0948_47c6_bed8,
        kind: Operational,
        category: Reliability,
        title: "A network's lease names do not read",
        explanation: "The file of names atomos wrote for a network does not read, so the \
                      leases on that network are named nothing until it does; said once \
                      for as long as it does not.",
        remedy: "The file is atomos's own: report the entry.",
        finding: None,
    };

    /// A start whose arguments name no network rightly.
    LEASE_NAMES_NOT_ASKED = {
        id: "lease-names-not-asked",
        message_id: 0xefef_5747_3d00_43ce_b1a5_6f19_8100_357b,
        kind: Operational,
        category: Reliability,
        title: "The lease names were asked wrongly",
        explanation: "atomos-lease-names takes the networks it names the leases of, each \
                      once, and a state directory from its unit (STATE_DIRECTORY). Its \
                      arguments named none, or a word that is no network, or one twice, or \
                      its unit named no state directory, so it ends without serving.",
        remedy: "The unit that ran it is atomos's own: report the entry.",
        finding: None,
    };
}

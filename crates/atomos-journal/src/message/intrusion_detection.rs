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
    /// The engine's journal socket could not be taken, or journald's socket
    /// it was connected to is gone, and the engine ends.
    INTRUSION_DETECTION_UNHEARD = {
        id: "intrusion-detection-unheard",
        message_id: 0x3e1e_265b_6978_4177_a6ea_84e5_746c_bd63,
        kind: Operational,
        category: Reliability,
        title: "The intrusion detection engine cannot say its findings to the journal",
        explanation: "The engine says its findings on a socket connected to \
                      journald that its unit hands it, so that each keeps the \
                      fields naming the device it found -- its address and \
                      hardware address --, which the engine's standard error, \
                      journald's stream, does not carry. That socket was not \
                      handed as one, or journald's socket it was connected to \
                      is gone: journald's socket unit was stopped or started \
                      anew, which puts a new socket at its path, where a \
                      restart of journald alone keeps the socket and loses \
                      nothing. A finding said from then on would lose its \
                      fields, so the engine ends, said on its standard error, \
                      and is started anew, connected to the socket that \
                      stands; the networks are not watched in between.",
        remedy: "Where journald's socket unit was started anew, nothing: the \
                 engine is too. Otherwise compare the engine's unit with the \
                 one the image carries; a unit that hands it no journal \
                 socket is a fault of the image.",
        finding: None,
    };
    /// A device that is not this machine sends router advertisements on a
    /// network this machine serves: `rogue-ipv6-router` of the network,
    /// raised by its first such router and said for each new one, ended by
    /// [`ROGUE_IPV6_ROUTER_CLEARED`].
    ROGUE_IPV6_ROUTER = {
        id: "rogue-ipv6-router",
        message_id: 0x2473_d4a1_dd44_400b_9458_027f_9298_1d0b,
        kind: Operational,
        category: Security,
        title: "A device advertises itself as an IPv6 router on a network this machine serves",
        explanation: "atomos serves every network IPv4 alone, so the IPv6 \
                      router of a network it serves is vacant: a device that \
                      sends router advertisements there becomes the router, \
                      and with RDNSS or a DHCPv6 server the resolver, of every \
                      client that keeps IPv6 on -- Windows, macOS, phones, \
                      printers --, past this machine's firewall and resolver. \
                      The intrusion detection engine read such an \
                      advertisement, sent on the link from a link-local \
                      address as a host takes one, from a device that is not \
                      this machine by the way the frame came, never by an \
                      address. ATOMOS_NETWORK names the network, \
                      ATOMOS_SOCKET the router's socket it was seen on, \
                      ATOMOS_PEER_ADDRESS and ATOMOS_PEER_HARDWARE_ADDRESS \
                      the device. An advertisement whose every lifetime is \
                      nought is said too: a host still takes its hop limit, \
                      link MTU, captive portal and its flags that send it to \
                      ask DHCPv6. It is said for each new device, and a \
                      device heard again, or come back after its time \
                      passed while the finding held, is counted, not said \
                      again; the finding lasts until the longest lifetime \
                      the devices' advertisements gave runs out, and an \
                      hour after each one's last advertisement at the \
                      least, whatever lifetime it gave. Past sixteen \
                      devices on one network it says that the finding is \
                      crowded, once each time it fills, and counts the \
                      rest. It is said only on a network this machine \
                      serves, never on one it joins, as an uplink. An \
                      advertisement sent to one client alone never reaches \
                      this machine's port, so its silence proves nothing.",
        remedy: "Find the device by its hardware address on the switch or \
                 access point behind the named socket, and switch on RA \
                 guard (RFC 6105) and DHCPv6-Shield (RFC 7610) on its \
                 ports, the router's port alone trusted -- as the build's \
                 finding control-plane-at-the-switch recommends. atomos \
                 blocks nothing: it cannot hold a foreign switch's ports.",
        finding: None,
    };
    /// No device advertises itself as an IPv6 router on a network this
    /// machine serves any more: the end of a [`ROGUE_IPV6_ROUTER`].
    ROGUE_IPV6_ROUTER_CLEARED = {
        id: "rogue-ipv6-router-cleared",
        message_id: 0x98c7_050b_883a_48d6_8dbc_b3f6_9bab_7670,
        kind: Operational,
        category: Security,
        title: "No device advertises itself as an IPv6 router on a network this machine serves",
        explanation: "The router advertisements said earlier for the network \
                      ATOMOS_NETWORK names have run out: the longest lifetime \
                      any of them gave its clients has passed, and an hour \
                      since each device's last advertisement, and it says \
                      how often they were heard again meanwhile. It says \
                      that no advertisement reached this machine's port \
                      since, not that the switch stops them; where more \
                      devices than the sixteen said were counted, it says \
                      so, and those may advertise still.",
        remedy: "Nothing, where RA guard was switched on at the switch. \
                 Where nothing was changed, the device stopped of itself, and \
                 is said again when it advertises once more.",
        finding: None,
    };
    /// A `DHCPv4` server that is not this machine answers on a network this
    /// machine serves, or a client chose one: `rogue-dhcp-server` of the
    /// network, raised by its first such server and said for each new one,
    /// ended by [`ROGUE_DHCP_SERVER_CLEARED`].
    ROGUE_DHCP_SERVER = {
        id: "rogue-dhcp-server",
        message_id: 0x7ea9_7724_c1fe_4d71_b39a_f92a_2fdb_7802,
        kind: Operational,
        category: Security,
        title: "A DHCP server that is not this machine serves a network this machine serves",
        explanation: "A client of a network this machine serves takes its \
                      address, router and resolver from whichever DHCP server \
                      answers first. The intrusion detection engine read a \
                      DHCP server's message from a device that is not this \
                      machine, by the way the frame came, never by an address \
                      -- known by its kind from whatever port, or by the \
                      ports of the first fragment of a datagram it sent in \
                      fragments --; or a client's broadcast request that \
                      chose a server whose identifier is none of this \
                      machine's -- a server that answers by unicast alone, \
                      found without asking --, or this machine's own for an \
                      offer this machine was not seen to make, a server \
                      answering in its name: the offers this machine sent are \
                      read off its own capture, and its DHCP server's own \
                      record of them is not asked, so that an offer the \
                      capture lost is said so too. ATOMOS_NETWORK names the \
                      network, ATOMOS_SOCKET the router's socket it was seen \
                      on, ATOMOS_PEER_ADDRESS the server's identifier -- the \
                      source address of a message that names none or of a \
                      fragment, this machine's own where a server answers in \
                      its name --, and ATOMOS_PEER_HARDWARE_ADDRESS the \
                      device that sent it or ATOMOS_CLIENT_HARDWARE_ADDRESS \
                      the client that chose it. It is said for each new \
                      server, and again when a server a client chose is heard \
                      from its own card; a server heard again, or come back \
                      after its time passed while the finding held, is \
                      counted, not said again; past sixteen servers on one \
                      network it says that the finding is crowded, once each \
                      time it fills, and counts the rest, a server heard from \
                      its own card taking the place of one a client's choice \
                      alone found, which then holds the finding for as long \
                      as the engine runs. It is said only on a network this \
                      machine serves, never on one it joins, as an uplink, \
                      and never of this machine's partner in a router pair as \
                      the call names it, its card and its addresses; the \
                      partner's card saying another address is a server of \
                      its own. The finding lasts until the longest lease the \
                      servers gave runs out, and an hour after each one's \
                      last message at the least -- for as long as the engine \
                      runs where no message of a server that reached this \
                      machine named a lease. The answers a switch carries to \
                      one client alone, which no request names their server \
                      in, never reach this machine's port: a Rapid Commit \
                      acknowledgement without the broadcast flag, the \
                      acknowledgement of a client rebinding, or rebooting \
                      without the broadcast flag, all of a renewal, and a \
                      refusal a server sends to the client's card.",
        remedy: "Find the device on the switch or access point behind the \
                 named socket, and switch on DHCP snooping with ARP \
                 inspection on its ports, the router's port alone trusted -- \
                 as the build's finding control-plane-at-the-switch \
                 recommends; a second DHCP server on purpose belongs on a \
                 network of its own. atomos blocks nothing: it cannot hold a \
                 foreign switch's ports.",
        finding: None,
    };
    /// No DHCP server but this machine is seen on a network it serves any
    /// more: the end of a [`ROGUE_DHCP_SERVER`].
    ROGUE_DHCP_SERVER_CLEARED = {
        id: "rogue-dhcp-server-cleared",
        message_id: 0x7561_8373_0b62_425a_82fa_d511_ca7e_3e3d,
        kind: Operational,
        category: Security,
        title: "No DHCP server but this machine is seen on a network this machine serves",
        explanation: "The DHCP servers said earlier for the network \
                      ATOMOS_NETWORK names have run out: the longest lease \
                      any of them gave has passed, and an hour since each \
                      one's last message, and it says how often they were \
                      heard again meanwhile. It says that none reached this \
                      machine's port since, not that the switch stops them; \
                      where more servers than the sixteen said were counted, \
                      it says so, and those may serve still.",
        remedy: "Nothing, where DHCP snooping was switched on at the switch. \
                 Where nothing was changed, the server stopped of itself, and \
                 is said again when it answers once more.",
        finding: None,
    };
}

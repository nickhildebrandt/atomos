// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-reflect, the multicast DNS reflector.

use super::Message;
use super::declaration::messages;

messages! {
    /// `atomos-reflect` was started with words it does not take.
    REFLECTOR_WORDS_REFUSED = Message {
        id: 0x8da9_1499_2e27_48b4_bf3c_a8ae_077a_2934,
        name: "reflector-words-refused",
        subject: "The reflector was started with words it does not take",
        explanation: "atomos-reflect takes two arguments -- the protocol, `mdns` or `ssdp`, and \
                      the path of its table -- or `--version`, and was started otherwise, as \
                      the entry says. It ended at once with status 2, and reflects nothing.",
        remedy: "Mend the unit or the command that started it; atomos's own units, \
                 atomos-reflect@mdns.service and atomos-reflect@ssdp.service, start it \
                 rightly.",
        finding: None,
    };

    /// The reflector could not start: the signals, its table or a socket.
    REFLECTOR_NOT_STARTED = Message {
        id: 0xb67c_1ef9_6d0e_4897_aaee_4203_edc4_1a03,
        name: "reflector-not-started",
        subject: "The reflector could not start",
        explanation: "The reflector of multicast DNS or SSDP could not start, and ended with \
                      status 1, for the reason the entry gives: the signals it ends by could \
                      not be waited for, its table -- which the build writes from the \
                      firewall's allowances -- could not be read or is not one, or a socket \
                      on a network's card could not be opened, its port taken by another \
                      program. Nothing is reflected between the networks until it starts; \
                      systemd starts it again.",
        remedy: "Where the table is refused, build and install the image again; where a \
                 port is taken, see which program holds 5353 or 1900 on that card and stop \
                 it -- atomos's reflector is the one that may.",
        finding: None,
    };

    /// A network's card is not there: nothing is reflected to or from it.
    REFLECTOR_CARD_ABSENT = Message {
        id: 0x14ba_1159_9bec_4b6e_8110_8b0e_52d4_40af,
        name: "reflector-card-absent",
        subject: "A network the reflector serves has no card",
        explanation: "The table names the network ATOMOS_REFLECT_NETWORK, and its card was \
                      not there as the reflector started: nothing is reflected to or from \
                      that network until the card appears, which starts the reflector \
                      again with it.",
        remedy: "Nothing, where the network's card comes later, as a VLAN or a USB card \
                 may; otherwise see why the machine lacks it -- a cable, a driver, a \
                 network renamed in the configuration.",
        finding: None,
    };

    /// What one pair of networks reflects, said as the reflector starts.
    REFLECTION_IN_FORCE = Message {
        id: 0xdd65_1a51_f47b_43ff_8562_396a_482d_2e2f,
        name: "reflection-in-force",
        subject: "What the reflector passes from one network into another",
        explanation: "As it starts, the reflector says each pair of its table: what \
                      ATOMOS_REFLECT_PROTOCOL announces on the network ATOMOS_REFLECT_FROM is \
                      re-sent into ATOMOS_REFLECT_INTO, record by record, as far as the \
                      firewall lets the clients of ATOMOS_REFLECT_INTO reach what is \
                      announced, and what they ask goes the other way. Nothing else is \
                      reflected.",
        remedy: "Nothing. To reflect more or less, change which networks may reach which \
                 in the configuration; the table follows the firewall.",
        finding: None,
    };

    /// The reflector's loop failed: it ends.
    REFLECTOR_LOOP_FAILED = Message {
        id: 0x6d29_3334_75db_4b40_b4f6_526f_9e09_eead,
        name: "reflector-loop-failed",
        subject: "The reflector's loop failed",
        explanation: "The loop the reflector waits on its sockets, its timer and its signals \
                      in failed, for the reason the entry gives, and the reflector ended \
                      with status 1; systemd starts it again.",
        remedy: "Read the reason: a loop that fails again and again lacks a resource of \
                 the kernel's -- descriptors or memory -- which the machine should be \
                 given.",
        finding: None,
    };

    /// A card appeared, vanished or was numbered anew: the reflector starts
    /// again.
    REFLECTOR_CARDS_CHANGED = Message {
        id: 0x96fe_7a4f_bd5f_4b28_beda_748d_711a_1bd9,
        name: "reflector-cards-changed",
        subject: "A network's card changed, and the reflector starts again",
        explanation: "The card of the network ATOMOS_REFLECT_NETWORK appeared, vanished or \
                      was numbered anew since the reflector started, so the sockets bound to \
                      the cards are no longer the machine's. The reflector ends with status \
                      75, and systemd starts it again with every card as it now is.",
        remedy: "Nothing, unless it recurs every few seconds: then see why the card comes \
                 and goes -- a loose cable, a failing driver.",
        finding: None,
    };

    /// What the reflector counted since it last said.
    REFLECTOR_COUNTS = Message {
        id: 0x38c5_46a2_13d9_4778_bbce_eb43_f233_7d18,
        name: "reflector-counts",
        subject: "What the reflector heard and sent",
        explanation: "Once a minute where anything was counted, and as it ends, the \
                      reflector says what it did since it last said: datagrams heard \
                      (ATOMOS_REFLECT_HEARD), sent (ATOMOS_REFLECT_SENT) and not sent \
                      (ATOMOS_REFLECT_UNSENT), reads that failed for another reason than \
                      that nothing was there (ATOMOS_REFLECT_UNREAD), records or pairs withheld as not allowed \
                      or with no room left to remember them (ATOMOS_REFLECT_WITHHELD), \
                      records not multicast into a network \
                      again within a second of their last multicast there \
                      (ATOMOS_REFLECT_REPEATED), records, questions or SSDP's datagrams \
                      past what one datagram heard may be multiplied by \
                      (ATOMOS_REFLECT_AMPLIFIED), \
                      datagrams over a sender's budget (ATOMOS_REFLECT_OVER_SENDER) or a \
                      network's (ATOMOS_REFLECT_OVER_NETWORK), records, questions or SSDP's \
                      datagrams not sent as they would pass the bytes a sender's or a \
                      network's budget lets be sent (ATOMOS_REFLECT_OVER_BYTES), and those ignored -- the \
                      machine's own, from beyond the link, malformed, a probe, a \
                      gateway's, or heard as it ends (ATOMOS_REFLECT_IGNORED).",
        remedy: "Nothing. Many over a budget mean a client floods its network; many past \
                 what a datagram may be multiplied by, a device that lays out its \
                 answers to be multiplied; many repeated, a device that repeats its \
                 answers within a second; many not sent, a card that refuses to send; \
                 many not read, a socket that holds errors on reading.",
        finding: None,
    };
}

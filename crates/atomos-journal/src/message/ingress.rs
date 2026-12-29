// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-ingress, the XDP ingress program's own (decision
//! 0086): its load and unload, each network attached and detached, the
//! boot's assessment of what it protects, and the clients that hold a lease
//! written into its table. Each of its runs ends with its work, and keeps
//! the journal's stream (decision 0256 §1): its entries carry the message's
//! name in brackets before their text, and no field of their own.

use super::declaration::messages;

messages! {
    /// The program was started with words none of its units starts it
    /// with.
    INGRESS_ASKED_WRONGLY = {
        id: "ingress-asked-wrongly",
        message_id: 0x3fb1_3b71_7c2c_4ea8_ade5_a984_1363_dbad,
        kind: Operational,
        category: Build,
        title: "The ingress program was started wrongly",
        explanation: "atomos-ingress is started by its units alone, and reads \
                      its words by its command line's tree first: a word it \
                      does not know, an attachment that does not read or a \
                      network given to clients that limits no DHCP is refused \
                      there (command-line-refused). This entry says what the \
                      tree cannot see: one network or interface given twice, \
                      a card the networks given do not arrive on or that no \
                      card of theirs is named, which ends the run with status \
                      1; or a run its tree never asks, with status 2. The \
                      entry says which. It did nothing.",
        remedy: "Where a unit of the image started it so, the image's units and \
                 the program disagree, a fault of the version: report it. \
                 Where a person started it by hand, nothing.",
        finding: None,
    };

    /// `load`: the ingress program loaded and pinned.
    INGRESS_LOADED = {
        id: "ingress-loaded",
        message_id: 0x4ff5_45e2_6c23_4d45_93dd_04fe_8456_57a9,
        kind: Operational,
        category: Security,
        title: "The ingress program is loaded",
        explanation: "The XDP ingress program was read from the verified system, \
                      passed the kernel's verifier, had its budgets written, and \
                      was pinned with its maps where the entry says, whatever an \
                      earlier load left there taken away first. The entry gives \
                      the tag the kernel gave the program. It protects no \
                      network yet: each network's unit attaches it.",
        remedy: "Nothing.",
        finding: None,
    };

    /// `load` failed: no network is protected by the program.
    INGRESS_NOT_LOADED = {
        id: "ingress-not-loaded",
        message_id: 0xff32_6cd1_8d21_4c67_99a3_52fe_9a04_fb54,
        kind: Operational,
        category: Security,
        title: "The ingress program could not be loaded",
        explanation: "The XDP ingress program was not loaded: its object could \
                      not be read, what an earlier load left pinned could not be \
                      taken away, or the kernel refused the program -- the entry \
                      says which, with the cause. No network is protected by it, \
                      no network's Kea serves, and the firewall still holds \
                      every rule. The boot's assessment fails for it.",
        remedy: "Read the cause. A kernel that refuses the program the image \
                 carries is a fault of the version, which the boot's assessment \
                 sends back; a pin that stays is mended by a restart.",
        finding: None,
    };

    /// `unload`: every pin taken away.
    INGRESS_UNLOADED = {
        id: "ingress-unloaded",
        message_id: 0xeeb8_99eb_158a_45f4_91b1_ce7a_e741_0301,
        kind: Operational,
        category: Security,
        title: "The ingress program is unloaded",
        explanation: "The ingress program's unit stopped, and every pin of the \
                      program, its maps and its links was taken away: it runs \
                      on no port, and the networks it protected are judged by \
                      the firewall's rules alone.",
        remedy: "Nothing, where the unit was stopped on purpose or the machine \
                 shuts down.",
        finding: None,
    };

    /// `unload` failed: a pin stays.
    INGRESS_NOT_UNLOADED = {
        id: "ingress-not-unloaded",
        message_id: 0xd967_20e9_30ee_4d5a_9d2a_2778_6ffd_d345,
        kind: Operational,
        category: Security,
        title: "The ingress program could not be unloaded whole",
        explanation: "The ingress program's unit stopped, and a pin of the \
                      program, its maps or its links could not be taken away: \
                      the program may still run on a port the entry's cause \
                      names.",
        remedy: "Start the unit atomos-ingress.service again, which takes every \
                 pin away before it loads; a restart of the machine leaves no \
                 pin.",
        finding: None,
    };

    /// `attach`: a network protected on its port.
    NETWORK_ATTACHED = {
        id: "ingress-attached",
        message_id: 0x619f_37e2_d7a0_4843_a9bd_7c04_0f9e_b950,
        kind: Operational,
        category: Security,
        title: "A network is protected by the ingress program",
        explanation: "A network's unit entered the network in the ingress \
                      program's table for the port its frames arrive on, made a \
                      link on each interface they are judged on where none ran \
                      the program there yet -- natively where the driver can, \
                      generically where it cannot -- and stated that the program \
                      protects it. The entry names the network's attachment, its \
                      port, and each interface with its link.",
        remedy: "Nothing.",
        finding: None,
    };

    /// `attach` failed: the network is not protected, and its Kea does
    /// not serve it.
    NETWORK_NOT_ATTACHED = {
        id: "ingress-not-attached",
        message_id: 0x263f_636e_276c_4c95_b724_e458_d4b3_db27,
        kind: Operational,
        category: Security,
        title: "A network could not be protected by the ingress program",
        explanation: "A network's unit could not attach the ingress program for \
                      it: its interface was not there or on no port, the pins \
                      could not be locked, the kernel refused an entry or a \
                      link, or the statement that it is protected could not be \
                      written -- the entry names the network's interface and \
                      the cause. The unit fails, the network's Kea, bound to \
                      it, does not serve the network, and the firewall still \
                      holds every rule. systemd starts the unit again as the \
                      interface appears.",
        remedy: "Read the cause. An interface not there is the hardware's or its \
                 wiring's; a refusal of the kernel's is a fault of the version, \
                 which the boot's assessment says.",
        finding: None,
    };

    /// `detach`: a network no longer protected.
    NETWORK_DETACHED = {
        id: "ingress-detached",
        message_id: 0x20ab_3b17_42e1_42f5_875e_13e7_e36e_e882,
        kind: Operational,
        category: Security,
        title: "A network is no longer protected by the ingress program",
        explanation: "A network's unit stopped -- its interface went, or the \
                      unit was stopped -- and withdrew the statement that the \
                      network is protected, its entries in the program's table, \
                      and each link no other network needs. The entry names the \
                      network's interface.",
        remedy: "Nothing, where the interface went or the unit was stopped on \
                 purpose: the unit is started again as the interface comes \
                 back.",
        finding: None,
    };

    /// `detach` failed: something of the network stays.
    NETWORK_NOT_DETACHED = {
        id: "ingress-not-detached",
        message_id: 0x37fb_59a4_b209_43e7_b79c_2971_7633_f803,
        kind: Operational,
        category: Security,
        title: "A network's protection could not be taken away whole",
        explanation: "A network's unit stopped, and its statement, an entry of \
                      the program's table or a link could not be taken away -- \
                      the entry names the network's interface and the cause. \
                      The program may still judge the network's frames by its \
                      entries.",
        remedy: "Start the network's unit again, or atomos-ingress.service, \
                 which takes every pin away; a restart of the machine leaves \
                 none.",
        finding: None,
    };

    /// The boot's assessment: a network the program protects.
    NETWORK_PROTECTED = {
        id: "network-protected-at-boot",
        message_id: 0x66ae_692b_a0b0_4559_9089_022c_43bd_6c8b,
        kind: Operational,
        category: Security,
        title: "The boot's assessment found a network protected",
        explanation: "The boot's assessment found the network's interface there, \
                      its statement naming the port it is on now, the program's \
                      table naming it on every interface its frames are judged \
                      on, a link running the program on each, and -- where the \
                      program limits its DHCP -- its Kea holding a socket on it. \
                      The entry names the network's interface and its port.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The boot's assessment: a network whose interface and sockets are not
    /// there, a fault of the hardware.
    NETWORK_ABSENT = {
        id: "network-absent",
        message_id: 0x6180_1043_48dd_4784_92e4_afc1_8d67_70ce,
        kind: Operational,
        category: Reliability,
        title: "A network of this machine has no interface here",
        explanation: "The boot's assessment found neither the network's interface \
                      nor any of its sockets -- its card, or every card of its \
                      bond, as the machine's binding names them by address or \
                      slot. The entry begins with the network's interface, and \
                      names the sockets it was looked for by, or that the \
                      binding names none. It is a fault of the machine's \
                      hardware or its wiring, which no restart mends and no \
                      other version would: the version on trial is not faulted \
                      for it, and the networks that are there are served.",
        remedy: "See to the card: seated, powered, cabled, and named by the \
                 machine's binding as the configuration says. Once it is there, \
                 its network's unit protects it.",
        finding: None,
    };

    /// The boot's assessment: a network whose interface is not there,
    /// though a socket it arrives on is.
    NETWORK_UNMADE = {
        id: "network-unmade",
        message_id: 0x80ae_9d7c_9e7b_4332_bf98_b40b_e06f_4f35,
        kind: Operational,
        category: Reliability,
        title: "A network's interface was not made",
        explanation: "The boot's assessment found the network's interface not \
                      there, though a socket it arrives on is -- the entry names \
                      the network's interface and the sockets that are there: \
                      NetworkManager did not make the VLAN or the bond, or udev \
                      did not name the card. It is a fault of this version or \
                      its configuration, and fails the boot's assessment.",
        remedy: "Read NetworkManager's and udev's entries of the boot for the \
                 interface. A version on trial falls back to the one before.",
        finding: None,
    };

    /// The boot's assessment: a network there that the program does not
    /// protect.
    NETWORK_UNPROTECTED = {
        id: "network-unprotected",
        message_id: 0x3deb_2352_51f9_4dd1_af61_8020_f233_ae6d,
        kind: Operational,
        category: Security,
        title: "A network that is there is not protected",
        explanation: "The boot's assessment found the network's interface there \
                      and the ingress program not protecting it -- the entry \
                      names the network's interface and why: its unit did not \
                      protect it, its statement names another port or none, \
                      the program's tables cannot be read, or the kernel's table \
                      or links do not hold it. It is a fault of this version, \
                      and fails the boot's assessment.",
        remedy: "Read the entries of the network's unit, atomos-ingress@ and the \
                 interface, of this boot. A version on trial falls back to the \
                 one before.",
        finding: None,
    };

    /// The boot's assessment: a network protected whose Kea holds no
    /// socket on it.
    NETWORK_UNSERVED = {
        id: "network-unserved",
        message_id: 0x75c1_493c_cf64_4b92_82a6_e666_e42a_39f3,
        kind: Operational,
        category: Reliability,
        title: "A network's Kea does not serve it",
        explanation: "The ingress program protects the network, and its Kea held \
                      no packet socket on its interface within the time the \
                      entry says: a configuration Kea refuses, or a Kea that \
                      fails at every start. The entry names the network's \
                      interface and its port. It is a fault of this version, \
                      and fails the boot's assessment.",
        remedy: "Read the entries of the network's Kea unit of this boot. A \
                 version on trial falls back to the one before.",
        finding: None,
    };

    /// The boot's assessment failed for the version's faults.
    INGRESS_ASSESSMENT_FAILED = {
        id: "ingress-assessment-failed",
        message_id: 0x9efa_275c_75ba_4091_ad89_1cf2_9bf5_02cb,
        kind: Operational,
        category: Security,
        title: "The boot's assessment of the ingress program failed",
        explanation: "At least one network is not protected or served as this \
                      version should: each was said before this entry as \
                      network-unmade, network-unprotected or network-unserved, \
                      and this entry names them all. The assessment's unit \
                      fails, and with it the boot of a version on trial, which \
                      falls back to the one before. A network said as \
                      network-absent is no fault of the version, and fails \
                      nothing.",
        remedy: "Read the entries before this one, a network each.",
        finding: None,
    };

    /// The clients' table holds every client that holds a lease.
    LEASE_HOLDERS_TOLD = {
        id: "lease-holders-told",
        message_id: 0xd510_f648_0dc2_490d_9d4b_cc6e_7a7b_d47b,
        kind: Operational,
        category: Security,
        title: "The ingress program knows the clients that hold a lease",
        explanation: "The ingress program's table of clients holds every client \
                      that holds a lease of the networks' Keas, and no other, as \
                      their lease files say: said at the first round, and once \
                      the table takes what it refused before. The entry gives \
                      how many clients it knows. A client it knows is held to \
                      its own budget; a newcomer to the shared one.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The clients' table could not be told every client.
    LEASE_HOLDERS_NOT_TOLD = {
        id: "lease-holders-not-told",
        message_id: 0x9715_9118_bf40_48fc_a68e_8ece_aabe_5b06,
        kind: Operational,
        category: Security,
        title: "The ingress program is not told every client that holds a lease",
        explanation: "The kernel refused a change of the ingress program's table \
                      of clients -- most often because it is full -- and the \
                      entry gives the cause. A client that holds a lease and is \
                      not in the table is held to a newcomer's budgets; one that \
                      is no longer known may keep its own. Said once for as long \
                      as the same cause lasts; lease-holders-told says the end.",
        remedy: "Where the table is full, the networks hold more clients than \
                 the program's table takes: report it. Otherwise read the \
                 cause.",
        finding: None,
    };

    /// Kea's leases could not be watched: the clients are no longer told.
    LEASES_NOT_WATCHED = {
        id: "leases-not-watched",
        message_id: 0x8e3c_ce12_6219_4869_931f_b94f_5800_8a2e,
        kind: Operational,
        category: Security,
        title: "Kea's leases cannot be watched",
        explanation: "The writer of the ingress program's clients could not watch \
                      Kea's state directory, or the directory above it, by \
                      inotify -- the entry gives the cause -- and ended. Its \
                      unit fails and is started again after a wait that grows; \
                      meanwhile the table keeps what it was last told, and a \
                      client whose lease ends stays known.",
        remedy: "Read the cause. Kea's state directory, /var/lib/kea, has to be \
                 readable by Kea's group, _kea, which the writer is a member of.",
        finding: None,
    };

    /// `attach-card`: a bond's card judged for every network on its bond.
    CARD_ATTACHED = {
        id: "ingress-card-attached",
        message_id: 0xe12f_f455_9094_4ec5_9a3c_1949_71bb_30d1,
        kind: Operational,
        category: Security,
        title: "A bond's card is judged by the ingress program",
        explanation: "A card of a bond has a unit of its own, started as the card \
                      appears: it entered every network on the bond for the card, \
                      made a link on the card where none ran the program there, \
                      and took away the networks' entries on an interface that \
                      went. The entry names the card, the networks, the link and \
                      whether the bond held the card already.",
        remedy: "Nothing.",
        finding: None,
    };

    /// `attach-card` failed: what the card takes in reaches its bond
    /// unjudged.
    CARD_NOT_ATTACHED = {
        id: "ingress-card-not-attached",
        message_id: 0x99dc_7133_3857_46a9_a4a5_ffb8_d7e0_56ba,
        kind: Operational,
        category: Security,
        title: "A bond's card could not be judged by the ingress program",
        explanation: "A card's unit could not judge the card for the networks on \
                      its bond: no card is yet the socket the machine's binding \
                      names -- the unit is started again -- or the pins could not \
                      be locked, or the kernel refused an entry or a link, and the \
                      refusal is stated by the card's name until the card goes \
                      and comes back. What the card takes in for those networks \
                      reaches the bond unjudged; the firewall still holds every \
                      rule. The entry names the card, the networks and the cause.",
        remedy: "Read the cause. A card not there is the hardware's or its \
                 wiring's; a refusal of the kernel's is a fault of the version, \
                 which the boot's assessment says.",
        finding: None,
    };

    /// `detach-card`: a bond's card no longer judged.
    CARD_DETACHED = {
        id: "ingress-card-detached",
        message_id: 0xcc92_73eb_86cf_41d9_aadc_fdf6_aa8a_06cc,
        kind: Operational,
        category: Security,
        title: "A bond's card is no longer judged",
        explanation: "A card's unit stopped: the networks' entries for the card and \
                      its link went. The entry names the card and the networks.",
        remedy: "Nothing.",
        finding: None,
    };

    /// `detach-card` failed: what stays of the card's entries is said.
    CARD_NOT_DETACHED = {
        id: "ingress-card-not-detached",
        message_id: 0xec77_7e86_b821_4800_800e_3ca1_edd5_17cc,
        kind: Operational,
        category: Security,
        title: "A bond's card could not be let go by the ingress program",
        explanation: "A card's unit stopped, and what the ingress program judged of \
                      the networks on the card could not all be taken away: the \
                      entry says what stays and why. A card that comes back is \
                      judged anew by its unit.",
        remedy: "Read the cause; a refusal of the kernel's is a fault of the \
                 version, which the boot's assessment says.",
        finding: None,
    };

    /// The boot's assessment: a card the machine's binding gives a bond is
    /// not here.
    CARD_ABSENT = {
        id: "ingress-card-absent",
        message_id: 0x4259_3262_f470_44f0_8e51_7178_9f42_3ad5,
        kind: Operational,
        category: Reliability,
        title: "A card of a network's bond is not here",
        explanation: "The machine's binding gives a bond the card the entry \
                      names, and the boot's assessment found it nowhere: a \
                      fault of the machine's hardware or its wiring, which no \
                      restart mends and no other version would. The version is \
                      not faulted for it; the bond's networks are served on its \
                      other cards, and the card is judged by its own unit once \
                      it is here.",
        remedy: "Look at the card the entry names: its cable, its link, and \
                 whether the kernel sees it at all. Where the binding names a \
                 card the machine no longer has, bind the machine again.",
        finding: None,
    };
}

/// The start of the text of a [`NETWORK_ABSENT`] entry of the network
/// `name`, as the journal's stream writes it -- what a claim finds the entry
/// by --: the one reader of its identifier beside the place that says it,
/// declared with it (C-WARNINGS-2).
#[must_use]
pub fn network_absent_named(name: &str) -> String {
    format!("[{}] {name}: ", NETWORK_ABSENT.id)
}

#[cfg(test)]
mod tests {
    /// Requirement: a claim finds the entry saying a network has no
    /// interface by the start of its line, the message's name and the
    /// network's, ended by a colon so that `lan` is not found in `lan2`
    /// (C-WARNINGS-2). Technique: equivalence classes (one network).
    /// Oracle: the name as the catalogue's page writes it.
    #[test]
    fn a_network_absent_is_found_by_its_name_and_the_network_s() {
        assert_eq!(super::network_absent_named("lan"), "[network-absent] lan: ");
    }
}

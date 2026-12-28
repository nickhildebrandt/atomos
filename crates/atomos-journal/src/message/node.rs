// SPDX-License-Identifier: Apache-2.0

//! The messages of the node agent, `atomos-node`: its observer of a
//! network kept apart (`atomos-node observe-isolation`, roadmap M5.74), and
//! its judgement of the machine's own state by the runtime checks
//! (`atomos-node serve-status`, decision 0302).

use super::Message;
use super::declaration::messages;

messages! {
    /// A device on a network whose clients its provider keeps apart reached
    /// this machine directly, past the provider (research network-isolation
    /// §6.1, roadmap M5.74): raised once for the network, by `atomos-node
    /// observe-isolation`, and ended by [`ISOLATION_LEAK_CLEARED`].
    ISOLATION_LEAK = Message {
        id: 0xddde_7bb8_294a_f65a_b4d6_ee38_578b_1b48,
        name: "isolation-leak",
        subject: "A device reaches this machine directly on a network kept apart",
        explanation: "On a network whose provider keeps its clients apart, every \
                      neighbour this machine has resolves to the provider's own \
                      hardware address: what one client sends another passes the \
                      provider, which forwards only what a machine of the project \
                      opens there. This machine's neighbour table holds a neighbour \
                      on the network, in a state the kernel confirmed, under a \
                      hardware address the provider does not answer with: a frame \
                      went between this machine and that device directly, so the \
                      switch or access point between them does not keep its ports \
                      apart, and the network's isolation does not hold there. \
                      ATOMOS_NETWORK names the network, ATOMOS_PEER_ADDRESS and \
                      ATOMOS_PEER_HARDWARE_ADDRESS the first such neighbour, \
                      ATOMOS_PROVIDER_HARDWARE_ADDRESSES what the provider answers \
                      with. It is said once for the network in a run of the \
                      observer, however many such neighbours there are, until a \
                      look at the table finds none; a new run says it again \
                      while it lasts.",
        remedy: "Keep the clients apart on the switch or access point the network \
                 runs over: protected ports or an isolated private VLAN, the \
                 provider's port the one that reaches every other; client \
                 isolation on an access point, across its access points too. \
                 Until then the devices on that switch reach each other and this \
                 machine directly, past the provider's firewall. The finding is \
                 about the wiring and changes nothing on the network. The \
                 kernel keeps the entry that proves it while it holds few \
                 neighbours, until the interface goes down: once the ports are \
                 kept apart, ip neigh flush dev and the network's name let it \
                 learn its neighbours anew, and the finding ends.",
        finding: None,
    };

    /// No neighbour on a network kept apart reaches this machine directly any
    /// more: the end of an [`ISOLATION_LEAK`] of the network.
    ISOLATION_LEAK_CLEARED = Message {
        id: 0x059d_caaa_aa84_6595_6cca_1f5e_aeee_ad94,
        name: "isolation-leak-cleared",
        subject: "No device reaches this machine directly on a network kept apart",
        explanation: "The isolation leak said earlier for the network \
                      ATOMOS_NETWORK names has ended: every neighbour this \
                      machine still has there in a state the kernel confirmed \
                      resolves to the provider's own hardware address. It says \
                      that no direct path is known now, not that the switch keeps \
                      its ports apart: a device that reaches this machine directly \
                      again raises the leak again.",
        remedy: "Nothing, where the switch or access point was set to keep its \
                 ports apart. Where nothing was changed, the kernel forgot the \
                 device that reached this machine, and the leak is said again \
                 when it reaches it directly once more.",
        finding: None,
    };

    /// A finding of a runtime check was cleared: the check judged its item
    /// fine or a notice again, or the item is gone (decision 0302).
    FINDING_CLEARED = Message {
        id: 0xa1c7_9f35_7e22_c597_b965_a436_9f66_277f,
        name: "finding-cleared",
        subject: "A finding of the machine's own checks cleared",
        explanation: "atomos-node, which judges the machine's status by the runtime \
                      checks of atomos's catalogue, found a problem it had raised \
                      mended: its check judged the item fine or a notice again, or \
                      the item is no longer there. ATOMOS_FINDING names the \
                      check's entry, ATOMOS_ITEM the item of `atomos status` it is \
                      about, ATOMOS_VERDICT the verdict it was open at last and \
                      ATOMOS_RAISED when it was raised, in RFC 3339.",
        remedy: "Nothing: the problem is no longer there. Where it comes and goes, \
                 the entries of the same finding say how often, and its entry's \
                 page among atomos's warnings what it means.",
        finding: None,
    };

    /// A finding of a runtime check was raised, or its verdict changed while
    /// open: its item judged a warning or a fault (decision 0302).
    FINDING_RAISED = Message {
        id: 0x413b_2afa_42ea_fee0_1121_950b_0215_a7f2,
        name: "finding-raised",
        subject: "A finding of the machine's own checks raised",
        explanation: "atomos-node, which judges the machine's status by the runtime \
                      checks of atomos's catalogue, found a problem: a check \
                      judged its item a warning or a fault, for the first time or \
                      at another verdict than before. ATOMOS_FINDING names the \
                      check's entry, ATOMOS_ITEM the item of `atomos status` it is \
                      about, ATOMOS_VERDICT the verdict and ATOMOS_RAISED when it \
                      was first raised, in RFC 3339. It stays open until an entry \
                      of finding-cleared names it.",
        remedy: "Do what `atomos status` says to do of the item, run as root for \
                 every value: the check's own text, by its verdict.",
        finding: None,
    };
}

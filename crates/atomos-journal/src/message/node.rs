// SPDX-License-Identifier: Apache-2.0

//! The messages of the node agent, `atomos-node`: its observer of a
//! network kept apart (`atomos-node observe-isolation`, roadmap M5.74),
//! its observer of the ways out a lease numbers (`atomos-node
//! observe-overlap`, attack-r7-1), its watch of a cluster member's pods'
//! tasks (`atomos-node cluster-tasks`, decision 0152 as amended
//! 2026-12-28, roadmap M5.271), and its judgement of the machine's own
//! state by the runtime checks (`atomos-node serve-status`, decision 0302).

use super::declaration::messages;
use crate::entry::FieldName;

messages! {
    /// A device on a network whose clients its provider keeps apart reached
    /// this machine directly, past the provider (research network-isolation
    /// §6.1, roadmap M5.74): raised once for the network, by `atomos-node
    /// observe-isolation`, and ended by [`ISOLATION_LEAK_CLEARED`].
    ISOLATION_LEAK = {
        id: "isolation-leak",
        message_id: 0xddde_7bb8_294a_f65a_b4d6_ee38_578b_1b48,
        kind: Operational,
        category: Security,
        title: "A device reaches this machine directly on a network kept apart",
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
    ISOLATION_LEAK_CLEARED = {
        id: "isolation-leak-cleared",
        message_id: 0x059d_caaa_aa84_6595_6cca_1f5e_aeee_ad94,
        kind: Operational,
        category: Security,
        title: "No device reaches this machine directly on a network kept apart",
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

    /// A way out's network, as its lease numbers it, overlaps what a
    /// tunnel of the project carries (attack-r7-1): raised once for the
    /// pair by `atomos-node observe-overlap`, and ended by
    /// [`TUNNEL_OVERLAP_CLEARED`].
    TUNNEL_OVERLAP = {
        id: "tunnel-overlap",
        message_id: 0x4ec7_98e8_c3b2_fe13_a1c8_7900_0d00_2e7e,
        kind: Operational,
        category: Security,
        title: "A way out's network overlaps what a tunnel carries",
        explanation: "The address a way out of this machine was handed by its \
                      provider's DHCP server lies in a network that overlaps a \
                      prefix a tunnel of the project carries -- a link's other \
                      site, or an access's network. What a tunnel carries is \
                      asked before every route of a lease, and the firewall lets \
                      it leave by the tunnel alone, so that no provider's route \
                      takes it out in the clear: that part of the way out's \
                      network is therefore reached through the tunnel while it is \
                      up, and nowhere while it is down -- the provider's router, \
                      its DNS server and the lease's renewal among it, where they \
                      lie there. ATOMOS_WAY_OUT names the way out, \
                      ATOMOS_WAY_OUT_NETWORK its network as the lease says it, \
                      ATOMOS_TUNNEL the tunnel and ATOMOS_CARRIED the prefix it \
                      carries. It is said once for each such pair in a run of the \
                      observer, until the way out's address no longer overlaps \
                      it; a new run says it again while it lasts. Nothing is \
                      changed: the tunnel keeps its prefixes first.",
        remedy: "Number the project's networks apart from what the provider hands \
                 out on that way out: give the network the tunnel carries -- the \
                 other site's network a link carries, or the access's own -- an \
                 address range no provider of the project's ways out uses, or have \
                 the provider's router hand out another range. Until then, the \
                 overlapping part of the way out's network is reached through the \
                 tunnel, or not at all.",
        finding: None,
    };

    /// A way out's network no longer overlaps what a tunnel carries: the
    /// end of a [`TUNNEL_OVERLAP`] of the pair.
    TUNNEL_OVERLAP_CLEARED = {
        id: "tunnel-overlap-cleared",
        message_id: 0x265c_4ab9_8b56_e4ec_8091_ccd6_7f15_d058,
        kind: Information,
        category: Build,
        title: "A way out's network no longer overlaps what a tunnel carries",
        explanation: "The overlap said earlier between the way out \
                      ATOMOS_WAY_OUT names and the prefix ATOMOS_CARRIED of the \
                      tunnel ATOMOS_TUNNEL has ended: no address the way out holds \
                      now lies in a network that overlaps it -- its lease ended, or \
                      it was handed another range.",
        remedy: "Nothing. A lease that numbers the way out into the prefix again \
                 raises the overlap again.",
        finding: None,
    };

    /// A pod of a member of a site's cluster reached its bound of tasks
    /// (decision 0152 as amended 2026-12-28; `atomos_node::pod_tasks`).
    POD_TASKS_BOUNDED = {
        id: "pod-tasks-bounded",
        message_id: 0x0df9_82d5_03c3_4f99_911f_780a_f2af_6792,
        kind: Operational,
        category: Reliability,
        title: "A pod reached its bound of tasks",
        explanation: "A pod of the cluster asked the kernel for a further process \
                      or thread beyond the most its member's kubelet lets one pod \
                      hold, and was refused: the program in it that asked saw \
                      fork(2) or clone(2) fail with EAGAIN. Every pod is bounded at \
                      a quarter of what the pods' group holds, so that two pods at \
                      their bounds leave the others half of it, and k3s keeps its \
                      own. ATOMOS_POD_NAMESPACE and ATOMOS_POD_NAME name the pod, \
                      ATOMOS_POD_UID is its identifier, ATOMOS_POD_TASKS_MAX its \
                      bound and ATOMOS_POD_TASKS_REFUSED how often it was refused \
                      so far. The entry is said for each pod the first time the \
                      watch finds it refused, and once more with its name where \
                      the first named it by its identifier alone; a watch started \
                      again says again each pod refused before.",
        remedy: "Read the pod's own logs: a program that starts processes or \
                 threads without end -- a fork bomb, a connection pool without a \
                 bound, a worker per request -- is held there and goes on \
                 failing. Bound it in the application, or give the workload \
                 fewer of them; a member with more memory holds more tasks.",
        finding: None,
    };

    /// The watch of a cluster member's pods' tasks ended, and with it the
    /// saying of [`POD_TASKS_BOUNDED`] until its unit starts it again.
    POD_TASKS_UNWATCHED = {
        id: "pod-tasks-unwatched",
        message_id: 0xad31_8000_4958_43e0_b661_0e8f_2bfb_6f6f,
        kind: Operational,
        category: Reliability,
        title: "The pods' tasks are watched no more",
        explanation: "atomos-node cluster-tasks could not go on watching the \
                      pods' groups of this member of the cluster, or the names \
                      of their containers' logs, and ended; the entry says why. \
                      The bounds of the pods' tasks hold without it -- the \
                      kernel keeps them -- but a pod that reaches its bound is \
                      not said in the journal until the watch runs again, which \
                      its unit starts again by itself.",
        remedy: "Read why in the entry: a group or a directory that cannot be \
                 read is the kubelet's or the kernel's, and a watch that ends \
                 again at once points at the machine's control groups. \
                 systemctl status atomos-pod-tasks.service says whether it \
                 runs again.",
        finding: None,
    };

    /// A finding of a runtime check was cleared: the check judged its item
    /// fine or a notice again, or the item is gone (decision 0302).
    FINDING_CLEARED = {
        id: "finding-cleared",
        message_id: 0xa1c7_9f35_7e22_c597_b965_a436_9f66_277f,
        kind: Information,
        category: Build,
        title: "A finding of the machine's own checks cleared",
        explanation: "atomos-node, which judges the machine's status by the runtime \
                      checks of atomos's catalogue, found a problem it had raised \
                      mended: its check judged the item fine or a notice again, or \
                      the item is no longer there. ATOMOS_FINDING names the \
                      check's entry, ATOMOS_ITEM the item of atomos's `status` it is \
                      about, ATOMOS_STATUS_VERDICT the verdict it was open at last \
                      and ATOMOS_RAISED when it was raised, in RFC 3339.",
        remedy: "Nothing: the problem is no longer there. Where it comes and goes, \
                 the entries of the same finding say how often, and its entry's \
                 page among atomos's warnings what it means.",
        finding: None,
    };

    /// A finding of a runtime check was raised, or its verdict changed while
    /// open: its item judged a warning or a fault (decision 0302).
    FINDING_RAISED = {
        id: "finding-raised",
        message_id: 0x413b_2afa_42ea_fee0_1121_950b_0215_a7f2,
        kind: Operational,
        category: Reliability,
        title: "A finding of the machine's own checks raised",
        explanation: "atomos-node, which judges the machine's status by the runtime \
                      checks of atomos's catalogue, found a problem: a check \
                      judged its item a warning or a fault, for the first time or \
                      at another verdict than before. ATOMOS_FINDING names the \
                      check's entry, ATOMOS_ITEM the item of atomos's `status` it is \
                      about, ATOMOS_STATUS_VERDICT the verdict and ATOMOS_RAISED when \
                      it was first raised, in RFC 3339. It stays open until an entry \
                      of finding-cleared names it.",
        remedy: "Do what atomos's `status` says to do of the item, run as root for \
                 every value: the check's own text, by its verdict.",
        finding: None,
    };
}

/// The field of [`FINDING_RAISED`] and [`FINDING_CLEARED`] that gives the
/// finding's verdict, a warning or a fault: the node's own name for it,
/// apart from the hardware harness's `ATOMOS_VERDICT`, a claim's verdict.
pub const STATUS_VERDICT: FieldName = FieldName::new("ATOMOS_STATUS_VERDICT");

/// Whether `message`, the catalogue's entry a reader found an entry of the
/// journal to be, is [`ISOLATION_LEAK`]: how the test daemon's claim knows
/// a leak the observer said, so that the observer stays its one sayer
/// (C-WARNINGS-2).
#[must_use]
pub fn is_isolation_leak(message: &atomos_catalogue::Entry) -> bool {
    message.id == ISOLATION_LEAK.id
}

/// The line `journalctl --catalog` explains [`ISOLATION_LEAK`] by:
/// `Subject: ` and its title, as the catalogue's stanza says it.
#[must_use]
pub fn isolation_leak_subject() -> String {
    format!("Subject: {}", ISOLATION_LEAK.title)
}

/// The `MESSAGE_ID` of [`ISOLATION_LEAK`] as the journal writes it: what
/// the test daemon's claim asks `journalctl` for, so that the observer stays
/// its one sayer (C-WARNINGS-2).
#[must_use]
pub fn isolation_leak_id() -> String {
    super::id(&ISOLATION_LEAK)
}

#[cfg(test)]
mod tests {
    use super::{
        ISOLATION_LEAK, ISOLATION_LEAK_CLEARED, is_isolation_leak, isolation_leak_subject,
    };

    /// Requirement: the test daemon's claim knows a leak by the message an
    /// entry is an instance of, and by its subject as `journalctl --catalog`
    /// explains it (C-WARNINGS-2). Technique: equivalence partitioning, the
    /// leak and an entry of another message. Oracle: the identifier and the
    /// title as the catalogue's page writes them.
    #[test]
    fn a_leak_is_known_by_its_message_and_explained_by_its_subject() {
        assert!(is_isolation_leak(&ISOLATION_LEAK));
        assert!(!is_isolation_leak(&ISOLATION_LEAK_CLEARED));
        assert_eq!(
            isolation_leak_subject(),
            "Subject: A device reaches this machine directly on a network kept apart"
        );
    }
}

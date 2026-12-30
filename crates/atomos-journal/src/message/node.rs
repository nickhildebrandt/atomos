// SPDX-License-Identifier: Apache-2.0

//! The messages of the node agent, `atomos-node`: its observer of a
//! network kept apart (`atomos-node observe-isolation`, roadmap M5.74), and
//! its watch of a cluster member's pods' tasks (`atomos-node cluster-tasks`,
//! decision 0152 as amended 2026-12-28, roadmap M5.271).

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

    /// A pod of a member of a site's cluster reached its bound of tasks
    /// (decision 0152 as amended 2026-12-28; `atomos_node::pod_tasks`).
    POD_TASKS_BOUNDED = Message {
        id: 0x0df9_82d5_03c3_4f99_911f_780a_f2af_6792,
        name: "pod-tasks-bounded",
        subject: "A pod reached its bound of tasks",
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
    POD_TASKS_UNWATCHED = Message {
        id: 0xad31_8000_4958_43e0_b661_0e8f_2bfb_6f6f,
        name: "pod-tasks-unwatched",
        subject: "The pods' tasks are watched no more",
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
}

// SPDX-License-Identifier: Apache-2.0

//! A site's Kubernetes cluster (roadmap M5.1, [decision 0148]): the
//! machines of one site that run k3s together, its control plane and its
//! datastore, said once in the site's block of the project file.
//!
//! ```yaml
//! sites:
//!   - name: berlin
//!     timezone: Europe/Berlin
//!     cluster:
//!       machines: [node1, node2, node3]
//! ```
//!
//! What is decided here:
//!
//! - **One cluster per site, and never across sites** (Q-361, the owner's
//!   F10 of 2026-12-20): the cluster is a property of the site, so that a
//!   member of another site's cluster cannot be written. Inside a site a
//!   write of etcd costs 1.4 to 2.6 ms; across sites 40 to 200 ms
//!   (measured, replication review §3.8).
//! - **One server, or three to seven; never two** (the owner, 2026-12-06,
//!   decision 4, Q-580; roadmap M5.14): every machine of the cluster is a
//!   server and a voter of its embedded etcd, which a cluster of one runs
//!   too (decision 0047, the owner's decision 3 of 2026-12-06). Two voters
//!   lose their quorum with either, as one does, and fail twice as often:
//!   there is no witness. An even number is the operator's to run, and said
//!   when the machine is built: four tolerate the loss of one, as three do,
//!   and six the loss of two, as five do ([`added_nothing`]). More than seven
//!   are refused until machines beyond the voters can join as agents
//!   (roadmap M16.5): every voter more is one more etcd confirms each write
//!   with, and seven is etcd's own most recommended.
//! - **Any machine may be a member, a router too** (Q-622, R-101; Q-623):
//!   what keeps the machine's own services apart from k3s is the layer k3s
//!   runs in, below the base (decision 0152), not a rule of its role.
//! - **What a member keeps**: etcd's data, on the member's pool -- a member
//!   that lost it is a voter the others no longer know -- and the vault
//!   opened at boot, from which the keyring gives k3s the cluster's
//!   authorities and its token.
//! - **Where its pods ask about names** (roadmap M5.245): of the resolver
//!   the member runs itself, on its address on the cluster's network -- the
//!   one address of the member's a pod reaches -- and of no other. A member
//!   that runs none gives its pods nobody to ask, never a resolver of
//!   another machine's, which a pod would ask in the clear
//!   ([`PODS_RESOLVER`], `Config::pods_resolver`).
//! - **The network the members speak on**: the one network every member is
//!   on at a static address -- a consequence, printed as a decision; where
//!   they share several, a choice two operators may rightly answer apart
//!   (decision 0100), `advertised_on:` written -- Kubernetes's advertise
//!   address, the one the members know each other by -- and refused as
//!   `choice-not-written` with nothing recommended -- asked with the
//!   project's other choices not written, all at once (S-CLASS-7): the
//!   networks each member is to be on at a static address are known from
//!   its file and the project before any machine is assembled
//!   ([`unwritten`], from `choices::settle`), as assembling them puts the
//!   addresses -- written, its network's first host where it provides it,
//!   or derived from its name.
//! - **The founder**: the first machine the block names. It founds the
//!   cluster where its own data is empty and no other member answers; any
//!   other joins a member that answers (`atomos-node cluster-join`).
//!
//! [decision 0148]: ../../../../docs/decisions/0148-k3s-the-cluster-of-a-site.md

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use atomos_brake::kept::Kept;
use atomos_ip_address::Prefix;
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::{Attachment, Entry, ImageFile, Instances, Project, refused};
use crate::error::{Error, Location};
use crate::schema::networks::parse_cidr;
use crate::schema::registry;
use crate::schema::{Config, at};

/// The addresses k3s gives its pods: its own default, said once, and
/// refused where a network of the project is within them.
pub const POD_RANGE: &str = "10.42.0.0/16";

/// What a site's missing `advertised_on` is proposed with: no network, as
/// nothing is recommended, but a placeholder that reads as none until the
/// file writes its own (as [`crate::choices::COUNT`] is).
const NETWORK: &str = "<network>";

/// What the name of each pod's interface on a member begins with: the host's
/// end of the pod's link, which flannel's bridge plugin names `veth` and
/// eight random hexadecimal digits and puts on the pods' bridge. A member's
/// firewall holds every interface so named to the member's own pods'
/// addresses (decision 0309, amended 2026-12-24), and so no interface the
/// configuration names begins so, on any machine
/// ([`crate::schema::units::not_a_pod_s`]).
pub const POD_INTERFACE_PREFIX: &str = "veth";

/// The bridge a member's own pods are on: flannel's.
pub const POD_BRIDGE: &str = "cni0";

/// The tunnel the pods' packets cross between members by: flannel's
/// `wireguard-native` backend's interface, of the name flannel gives it.
pub const POD_TUNNEL: &str = "flannel-wg";

/// The resolver file the kubelet tells a member's pods of (k3s's
/// `resolv-conf`; roadmap M5.245): atomos's own, naming the member's own
/// resolver on its address on the cluster's network, or no name server
/// where the member runs none ([`crate::schema::Config::pods_resolver`]).
/// Without it k3s's agent, finding no name server but the loopback in the
/// machine's own file, writes one of its own naming Google's resolvers: a
/// third party's, which pods would ask in the clear given any way out.
pub const PODS_RESOLVER: &str = "/etc/rancher/k3s/resolv.conf";

/// The addresses k3s gives its services: its own default.
pub const SERVICE_RANGE: &str = "10.43.0.0/16";

/// [`POD_RANGE`], as a prefix: the askers the member's resolver answers
/// its pods as (roadmap M5.245).
pub const POD_PREFIX: Prefix = Prefix::block(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 0)), 16);

/// [`SERVICE_RANGE`], as a prefix.
const SERVICES: Prefix = Prefix::block(IpAddr::V4(Ipv4Addr::new(10, 43, 0, 0)), 16);

/// The address of the cluster's resolver among the services': k3s's own.
pub const CLUSTER_RESOLVER: &str = "10.43.0.10";

/// The port of k3s's API server and supervisor, which every member asks
/// every other on.
pub const API_PORT: u16 = 6443;

/// etcd's port for its clients: the API servers of the other members.
pub const ETCD_CLIENT_PORT: u16 = 2379;

/// etcd's port for its peers: the other members' etcd.
pub const ETCD_PEER_PORT: u16 = 2380;

/// The kubelet's port, which the API servers ask for a pod's logs and
/// exec.
pub const KUBELET_PORT: u16 = 10250;

/// The UDP port flannel's `WireGuard` backend carries the pods' traffic
/// between members on, encrypted (flannel's `wireguard-native`).
pub const POD_TUNNEL_PORT: u16 = 51820;

/// The release of k3s a member runs, as a literal: the newest stable when it
/// was pinned (2026-12-16). Said once, here, and read where a literal is
/// needed -- the address its binary is downloaded from, joined at compile
/// time -- and as [`K3S_VERSION`] everywhere else.
#[macro_export]
macro_rules! k3s_version {
    () => {
        "v1.37.4+k3s1"
    };
}

/// The release of k3s a member runs ([`k3s_version`]).
pub const K3S_VERSION: &str = k3s_version!();

/// The SHA-256 of the release's binary for x86-64, as the release's own
/// `sha256sum-amd64.txt` lists it: what the binary a build downloads is
/// held to beside the lock list's pin -- k3s signs nothing a build could
/// check -- and what a member's claim asks of the binary it runs.
pub const K3S_SHA256: &str = "ad6b0a993104a25431e33689048daa021c446e0dbe084da22ab3efe4cea65107";

/// The binary's size, in bytes.
pub const K3S_SIZE: u64 = 81_477_794;

/// Where the binary is in the image.
pub const K3S_PROGRAM: &str = "/usr/bin/k3s";

/// k3s's configuration, which the image ships.
pub const K3S_SETTINGS: &str = "/etc/rancher/k3s/config.yaml";

/// Where k3s writes the administrator's kubeconfig at every start
/// (`write-kubeconfig`), which every `k3s kubectl` of the module's and the
/// claims' names (`--kubeconfig`): in k3s's own directory under `/run`,
/// never k3s's default in `/etc/rancher/k3s`, the image's, where k3s makes
/// only a link to it (STD-STRUCT-27, decision 0094).
pub const K3S_KUBECONFIG: &str = "/run/k3s/k3s.yaml";

/// k3s's unit.
pub const K3S_UNIT: &str = "k3s.service";

/// The directory of k3s's settings' drop-ins, which k3s reads beside its
/// settings, after them, each in the order of its name (`config.yaml.d`).
pub const K3S_SETTINGS_DROP_INS: &str = "/etc/rancher/k3s/config.yaml.d";

/// The unit that lays the cluster's authorities down before k3s starts.
pub const AUTHORITIES_UNIT: &str = "atomos-k3s-authorities.service";

/// The unit that answers k3s's unit what a member's pool records of
/// etcd's data -- started by its socket for a connection, it accepts that
/// one, answers it and ends (atomos-modules' `k3s::FOUNDING_UNIT`,
/// D-20261225-0413-3) -- whose `AppArmor` profile is enforced
/// ([`crate::expectations::ENFORCED`]).
pub const FOUNDING_UNIT: &str = "atomos-cluster-founding.service";

/// The credential [`AUTHORITIES_UNIT`] is handed the cluster's entry as,
/// which `atomos-node cluster-authorities` reads (`atomos_node::cluster::
/// CREDENTIAL`, held equal by atomos-modules' `tests/k3s.rs`): what its
/// failed start names where the keyring gave it nothing.
pub const AUTHORITIES_CREDENTIAL: &str = "cluster";

/// The unit that says each pod of a member that reaches its bound of tasks
/// (`atomos-node cluster-tasks`, decision 0152 as amended 2026-12-28).
pub const POD_TASKS_UNIT: &str = "atomos-pod-tasks.service";

/// Where k3s keeps the cluster's state on a member: etcd's data under
/// `server/db`, what k3s unpacks of itself under `data`, and containerd's
/// images under `agent` -- k3s's own place, which a member keeps on its
/// pool.
pub const CLUSTER_DATA: &str = "/var/lib/rancher/k3s";

/// What k3s keeps on a member beside [`CLUSTER_DATA`], on the machine's
/// own filesystem, as its uninstall script takes them away again: the
/// kubelet's root directory (`--root-dir`, by default), each pod's volumes
/// in it -- the secrets a pod is given among them -- and the container
/// network's, where the address manager of its plugins writes which pod
/// holds which address (host-local's `dataDir`, by default). No service
/// of the project's keeps its state there.
pub const K3S_BESIDE: [&str; 2] = ["/var/lib/kubelet", "/var/lib/cni"];

/// Where k3s keeps its certificates on a member, under [`CLUSTER_DATA`]:
/// the cluster's authorities the vault laid down, and what k3s issued with
/// them -- among them etcd's, which a client of etcd is taken by.
pub const K3S_TLS: &str = "/var/lib/rancher/k3s/server/tls";

/// Below [`CLUSTER_DATA`], where `atomos-node cluster-join` lays the policy
/// of the Pod Security labels for k3s to apply at its start (decision
/// 0148): among the manifests its deploy controller applies.
pub const POLICY_MANIFEST: &str = "server/manifests/atomos-pod-security-labels.yaml";

/// Below [`CLUSTER_DATA`], where `atomos-node cluster-join` lays the policy
/// that keeps every object written by hand out of a workload's namespace
/// for k3s to apply at its start (roadmap M5.88): among the manifests its
/// deploy controller applies.
pub const WORKLOAD_OBJECTS_MANIFEST: &str = "server/manifests/atomos-workload-objects.yaml";

/// The policy that refuses every pod a node of the cluster asks to create
/// (decision 0148, "What one member's root holds"): its name, its
/// binding's too. atomos runs no static pod, so the one pod a node may
/// create -- a mirror pod -- would be the node's word alone about a
/// workload, which a Service's endpoints take for a copy of it.
pub const NODE_PODS_POLICY: &str = "atomos-node-pods";

/// What the user name of every node of the cluster begins with: its
/// kubelet's certificate names it `system:node:<name>`, the one form
/// Kubernetes's node authorizer and `NodeRestriction` take for a node.
/// The policy [`NODE_PODS_POLICY`] refuses by it alone: a member of the
/// group `system:nodes` by another name, or a name of this form without
/// the group, is given no pod by the cluster's roles (measured on k3s
/// v1.37.4+k3s1, 2027-01-01).
pub const NODE_USER_PREFIX: &str = "system:node:";

/// Why the policy [`NODE_PODS_POLICY`] refuses, after the requester and
/// the pod it names: the one text the policy says and its claim asks for.
pub const NODE_PODS_REFUSAL: &str = "a node creates no pod: atomos runs no static pod, and a \
                                     mirror pod would be a node's word alone about a workload \
                                     (decision 0148)";

/// Below [`CLUSTER_DATA`], where `atomos-node cluster-join` lays the policy
/// [`NODE_PODS_POLICY`] for k3s to apply at its start: among the manifests
/// its deploy controller applies.
pub const NODE_PODS_MANIFEST: &str = "server/manifests/atomos-node-pods.yaml";

/// Below [`CLUSTER_DATA`], the kubeconfig k3s writes for its kubelet on a
/// member, which shows the node's own certificate (`system:node:<name>`,
/// group `system:nodes`): what a claim asks the API server as, where it
/// asks what a node may.
pub const KUBELET_KUBECONFIG: &str = "agent/kubelet.kubeconfig";

/// The set of atomos's table that a frame from a pod's interface is held
/// to: the member's own subnet of [`POD_RANGE`], as flannel gives it at
/// k3s's start (decision 0148).
pub const PODS_SET: &str = "pods_own";

/// Where k3s's unit writes that set's element once flannel has said it,
/// and loads it from -- as every load of the ruleset includes it.
pub const PODS_FILE: &str = "/run/atomos-k3s-pods/own.nft";

/// The dataset [`CLUSTER_DATA`] is, below the pool's root: a name with a
/// hyphen, which no dataset a configuration declares can have.
pub const CLUSTER_DATASET: &str = "atomos-k3s";

/// The room [`CLUSTER_DATASET`] keeps of its own (Q-287): a GiB, so that
/// etcd -- whose database a cluster of a site keeps at tens of MiB, and
/// whose log it cuts into 64 MiB files and keeps five of -- is never
/// stopped by what else fills the pool, as etcd stops writing where its
/// disk is full and the cluster with it.
pub const CLUSTER_RESERVATION: u64 = 1 << 30;

/// The subgroup of k3s's control group its own processes run in
/// (`DelegateSubgroup=`): k3s, containerd, etcd and the containers' shims.
/// The control group a unit delegates may hold processes or enable
/// controllers for its children, not both (cgroup v2's rule of no internal
/// processes), and the kubelet enables them in it for its pods (roadmap
/// M11.22).
pub const K3S_SUBGROUP: &str = "supervisor";

/// The kubelet's root of control groups: k3s's own, which its unit
/// delegates to it (`Delegate=`) in the workload's slice,
/// [`crate::layers::WORKLOAD`] -- where k3s and every pod it starts run,
/// below the base (decision 0152; Q-623). k3s runs the kubelet and runc
/// with the control-group file system's driver there, so that what the
/// kubelet, runc and `KubeVirt`'s `virt-handler` write below it -- a
/// hotplugged volume's device among it -- has one writer and is never
/// rewritten by systemd (roadmap M11.22, measurement 0408).
pub const PODS_ROOT: &str = "/workload.slice/k3s.service";

/// The pods' control group, as the kubelet makes it below [`PODS_ROOT`]
/// with the control-group file system's driver.
pub const PODS_GROUP: &str = "workload.slice/k3s.service/kubepods";

/// A pod is bounded at one part in this many of the tasks the pods' group
/// holds, so that two pods at their bounds leave the others half of it
/// (decision 0152 as amended 2026-12-28): the kubelet's `pod-max-pids`
/// `atomos-node` works out at every start of k3s
/// (`atomos_node::kubelet::POD_PARTS`, held equal by a test), which the
/// claim `k3s:pods_tasks` asks of the running kubelet.
pub const POD_PARTS: u64 = 4;

/// What k3s holds of its tasks running no pod, at its most (measurement
/// 0488): the most pods the kubelet runs are what k3s's own carries beside
/// it (`atomos_node::kubelet::K3S_ALONE`, held equal by a test), which the
/// claim `k3s:pods_tasks` asks of the running kubelet.
pub const K3S_ALONE: u64 = 27;

/// What k3s holds more for each pod it runs, at its most (measurement
/// 0488; `atomos_node::kubelet::K3S_PER_POD`, held equal by a test).
pub const K3S_PER_POD: u64 = 13;

/// The kubelet's own most pods, which no member exceeds
/// (`atomos_node::kubelet::MOST_PODS`, held equal by a test).
pub const MOST_PODS: u64 = 110;

/// The kubelet keeps one part in this many of the workload's bound of
/// tasks for k3s (decision 0152 as amended 2026-12-28): its
/// `kube-reserved` `pid` `atomos-node` works out at every start of k3s
/// (`atomos_node::kubelet::K3S_PARTS`, held equal by a test), which the
/// claim `k3s:pods_tasks` asks of the running kubelet.
pub const K3S_PARTS: u64 = 8;

/// The controllers of the kubelet's that systemd manages, delegated to
/// k3s's unit by name (`Delegate=`). The kubelet refuses a root of control
/// groups that lacks any controller of its own list (`cpu`, `cpuset`,
/// `hugetlb`, `memory`, `pids`; `getSupportedUnifiedControllers`,
/// `cgroup_manager_linux.go`) that the kernel has. systemd enables a unit's
/// delegated controllers in every control group from the root down to the
/// unit, whose own group is the kubelet's root ([`PODS_ROOT`]), and keeps
/// them enabled through every reload. So systemd stays the one writer of
/// the control groups it made (its single-writer rule,
/// `CGROUP_DELEGATION.md`; D-20261223-0720), the unit the one writer of
/// what it was delegated, and the kubelet's root holds every controller
/// here.
pub const DELEGATED_CONTROLLERS: [&str; 4] = ["cpu", "cpuset", "memory", "pids"];

/// The one controller of the kubelet's list that systemd does not manage.
/// No unit can be delegated it (`Delegate=` ignores the name), and systemd
/// enables it in no control group. It is off on a member's kernel
/// (`cgroup_disable=`, the k3s claims' `CLUSTER_COMMAND_LINE`), so the
/// kernel does not list it and the kubelet does not require it. No control
/// group could bound a pod's huge pages then, so a member has none: its
/// kernel settings hold both counts of them at 0
/// (`crate::schema::Config::cluster_sysctls`, each a claim).
pub const UNMANAGED_CONTROLLER: &str = "hugetlb";

/// The most voters a cluster may have, until machines beyond them can join
/// as agents (roadmap M16.5): seven, the most etcd recommends.
pub const MOST_VOTERS: usize = 7;

/// Whether a cluster of `count` servers is one atomos runs: one, or three
/// to [`MOST_VOTERS`] (roadmap M5.14).
#[must_use]
fn runs(count: usize) -> bool {
    count == 1 || (3..=MOST_VOTERS).contains(&count)
}

/// What an even number of `count` servers adds over the odd number below
/// it: nothing to the losses the cluster survives, said as it is built.
/// `None` for an odd number, and for one.
#[must_use]
pub fn added_nothing(count: usize) -> Option<String> {
    (count >= 4 && count.is_multiple_of(2)).then(|| {
        let below = count - 1;
        format!(
            "{count} servers keep etcd's quorum through the loss of {}, as {below} do: the \
             {count}th adds no fault tolerance, and one more voter for every write to wait for",
            (below - 1) / 2
        )
    })
}

/// A site's cluster, as the project file writes it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteCluster {
    /// The machines that run it, each a server of its control plane: the
    /// first named founds it.
    pub machines: Vec<Spanned<String>>,
    /// The network its members know each other by, where they share
    /// several at static addresses: a choice there, refused written where
    /// they share one, which is a consequence.
    #[serde(default)]
    pub advertised_on: Option<Spanned<String>>,
    /// That a member reported the cluster founded -- `true`, written by the
    /// operator's console from the report (the coordinator's decision 2 of
    /// 2026-12-30 on madeonce; acts-r8's corollary 3): from then on no
    /// version names a founder, and every member only joins. Absent, the
    /// build does not know, and says so: the first member founds it only
    /// where its own pool's record says etcd's data were never made.
    #[serde(default)]
    pub founded: Option<Spanned<bool>>,
}

impl registry::Described for SiteCluster {
    const BLOCK: &'static registry::Block = {
        let (machines, advertised_on, founded) = match None::<&Self> {
            Some(Self {
                machines,
                advertised_on,
                founded,
            }) => (Some(machines), Some(advertised_on), Some(founded)),
            None => (None, None, None),
        };
        &registry::Block {
            name: "SiteCluster",
            help: "The machines of a site that run its Kubernetes cluster together.",
            closed: true,
            fields: &[
                registry::Field::of(
                    machines,
                    "machines",
                    registry::Kind::Fact,
                    registry::Absence::Refused(
                        "which machines run the site's cluster, each a server and a voter of its \
                            etcd; nothing else says which machines are its servers",
                    ),
                    "The machines that run it, each a server of its control plane; the first \
                        named starts it.",
                ),
                registry::Field::of(
                    advertised_on,
                    "advertised_on",
                    registry::Kind::Choice,
                    registry::Absence::Unwritten(
                        "choice-not-written: where the members share several networks at static \
                            addresses, the one they know each other by; nothing is recommended, \
                            as only the operator knows which carries the cluster's traffic; \
                            refused written where they share one, which is the cluster's",
                    ),
                    "The network the members know each other by, where they share several at \
                        static addresses.",
                ),
                registry::Field::of(
                    founded,
                    "founded",
                    registry::Kind::Fact,
                    registry::Absence::Assumed(
                        "not known whether the cluster was founded, which the build says: the \
                            first member named founds it only where its own pool's record says \
                            etcd's data were never made -- a member whose disk was replaced \
                            would found it anew, until a member's report of the founding is \
                            written here",
                    ),
                    "`true` once a member reported the cluster founded, as the operator's \
                        console writes it from the report: no version names a founder from \
                        then on, and every member only joins.",
                ),
            ],
        }
    };
}

/// A member of a cluster, as the others know it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Its name, which is its node's.
    pub name: String,
    /// Its address on the cluster's network, without the prefix length.
    pub address: String,
}

/// What a member of a cluster is told of it, as the project is assembled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cluster {
    /// The cluster's name: its site's.
    pub name: String,
    /// The network its members speak on.
    pub network: String,
    /// Where the network is written in the block, where it is, rather than
    /// the one network every member shares at a static address.
    pub network_at: Option<Location>,
    /// Every member, in the order the block names them: the first the
    /// founder, until the cluster is reported founded.
    pub members: Vec<Member>,
    /// Whether a member reported the cluster founded ([`SiteCluster::founded`]).
    pub founded: bool,
    /// Where the block says a member reported the cluster founded: what
    /// the founding is said of once it is; none before.
    pub founded_at: Option<Location>,
    /// This machine's address on the network, without the prefix length.
    pub address: String,
    /// Where the block is in the project file: what everything of the
    /// cluster is derived from.
    pub entered: Location,
    /// Where the block names its first member: what the members are said
    /// of.
    pub members_at: Option<Location>,
    /// The objects of the workloads it runs, as the one file k3s is given
    /// ([`crate::workload::objects::file`]): what the image ships for
    /// `atomos-node cluster-join` to lay among the manifests k3s applies,
    /// the file with no object where the project declares no workload.
    pub objects: String,
    /// Every entry of the project's vault the workloads it runs name, each
    /// where it is named: what a member's vault carries for the one writer
    /// of the workloads' Secrets, and what the build makes where a
    /// workload's `generated` names it (roadmap M5.37).
    pub secrets: Vec<crate::workload::projection::Named>,
    /// The generations of each of [`Self::secrets`] the project's vault
    /// holds, as `objects` was derived with them: what the record of a
    /// member's build says its image was built with, which a rotation's
    /// next phase waits for on every member (decision 0060 as amended
    /// 2026-12-30).
    pub generations: crate::workload::projection::Generations,
}

impl Cluster {
    /// Each entry of [`Self::generations`] as the record of a member's
    /// build keeps it.
    #[must_use]
    pub fn vault_entries(&self) -> Vec<crate::workload::projection::VaultEntry> {
        crate::workload::projection::VaultEntry::each(&self.generations)
    }

    /// The founder's name: the first member the block names -- none once
    /// a member reported the cluster founded, when every member only joins
    /// (acts-r8's corollary 3: a founder whose disk was replaced would
    /// found anew).
    #[must_use]
    pub fn founder(&self) -> Option<&str> {
        if self.founded {
            return None;
        }
        self.members.first().map(|member| member.name.as_str())
    }

    /// Every member but `machine`, in the block's order.
    pub fn others<'a>(&'a self, machine: &'a str) -> impl Iterator<Item = &'a Member> {
        self.members
            .iter()
            .filter(move |member| member.name != machine)
    }
}

/// What a member is told of its cluster as it is assembled, before every
/// other machine is: the cluster's name and its members', in the block's
/// order -- their network and addresses follow from all of them, and
/// [`clustered`] tells them once every machine is assembled. None for a
/// machine of no cluster.
pub(super) fn provisional(project: &Project, entry: &Entry) -> Option<Cluster> {
    let (site, block) = project.sites.iter().find_map(|site| {
        let block = site.cluster.as_ref()?;
        block
            .value
            .machines
            .iter()
            .any(|named| named.value == entry.name.value)
            .then_some((site, block))
    })?;
    Some(Cluster {
        name: site.name.value.clone(),
        network: String::new(),
        network_at: None,
        members: block
            .value
            .machines
            .iter()
            .map(|named| Member {
                name: named.value.clone(),
                address: String::new(),
            })
            .collect(),
        founded: reported(block),
        founded_at: block.value.founded.as_ref().map(at),
        address: String::new(),
        entered: at(block),
        members_at: block.value.machines.first().map(at),
        objects: String::new(),
        secrets: Vec::new(),
        generations: crate::workload::projection::Generations::new(),
    })
}

/// What the cluster that runs a project's workloads is given.
#[derive(Debug, Default)]
pub struct Given {
    /// The one file of their objects ([`crate::workload::objects::file`]).
    pub objects: String,
    /// The entries that keep their data (roadmap M5.87).
    pub kept: Kept,
    /// The entries of the vault their lines name (roadmap M5.37).
    pub secrets: Vec<crate::workload::projection::Named>,
    /// The generations of each of them the vault holds.
    pub generations: crate::workload::projection::Generations,
}

/// What the cluster that runs `project`'s workloads is given, as the
/// project at `path` declares them, each secret they project at its
/// active generation in `generations`: the one file of their objects, the
/// entries that keep their data (roadmap M5.87) and the entries of the
/// vault they name (roadmap M5.37). The project's workloads run in one
/// cluster -- its one site's that has one: which site runs them where
/// several do is the primary site's (roadmap M5.30), not built. The one
/// derivation of them: assembled with the generations the vault said as
/// the project was read, and derived again by a build that changed one.
///
/// # Errors
///
/// [`Error::Invalid`] at a second site's cluster where the project declares
/// a workload or an entry; as [`crate::workload::Platform::of`] and
/// [`crate::workload::objects::of`].
pub fn given(
    project: &Project,
    path: &str,
    generations: &crate::workload::projection::Generations,
) -> Result<Given, Error> {
    let declared = [crate::workload::Declared::by_the_project(project, path)];
    if declared[0].is_empty() {
        return Ok(Given {
            objects: crate::workload::objects::file(&[]),
            ..Given::default()
        });
    }
    let mut blocks = project
        .sites
        .iter()
        .filter_map(|site| site.cluster.as_ref().map(|block| (site, block)));
    if let (Some((first, _)), Some((second, block))) = (blocks.next(), blocks.next()) {
        return Err(refused(
            path,
            at(block),
            "sites.cluster",
            (
                "a second cluster in a project that declares workloads or entries",
                "one site's cluster, which runs them",
            ),
            format!("{:?} beside {:?}", second.name.value, first.name.value),
            "keep one site's cluster: the project's workloads and their entries run in one, and \
             which site's runs them where several sites have one is the primary site's \
             (roadmap M5.30), not built yet",
        ));
    }
    let platform =
        crate::workload::Platform::of(&crate::workload::Context::of(project, &[]), &declared)?;
    let secrets: Vec<crate::workload::projection::Named> = platform
        .workloads
        .iter()
        .flat_map(|running| crate::workload::projection::named(running.declaration.declared))
        .collect();
    Ok(Given {
        objects: crate::workload::objects::file(&crate::workload::objects::all(
            &platform,
            generations,
        )?),
        kept: crate::workload::kept::of(&platform),
        generations: generations
            .iter()
            .filter(|(entry, _)| secrets.iter().any(|named| named.entry == **entry))
            .map(|(entry, kept)| (entry.clone(), *kept))
            .collect(),
        secrets,
    })
}

/// Each site's cluster on its own terms, as the project file is read: its
/// machines the project's, each at the site and a single machine, none
/// twice, and as many as can vote.
///
/// # Errors
///
/// [`Error::Invalid`] at what is refused.
pub(super) fn check(project: &Project, path: &str) -> Result<(), Error> {
    for site in &project.sites {
        let Some(block) = &site.cluster else {
            continue;
        };
        let machines = &block.value.machines;
        crate::schema::once(path, machines, "sites.cluster.machines", "member")?;
        for named in machines {
            let entry = project
                .machines
                .iter()
                .find(|entry| entry.name.value == named.value)
                .ok_or_else(|| {
                    refused(
                        path,
                        at(named),
                        "sites.cluster.machines",
                        (
                            "a member the project does not have",
                            "one of the project's machines",
                        ),
                        format!("{:?}", named.value),
                        "a cluster's members are machines of its project: declare it under \
                         `machines`, or name one that is there",
                    )
                })?;
            single(path, named, entry)?;
            at_its_site(project, path, &site.name.value, named, entry)?;
        }
        voters(path, block)?;
        reported_true(path, block)?;
    }
    Ok(())
}

/// Whether a member reported `block`'s cluster founded.
fn reported(block: &Spanned<SiteCluster>) -> bool {
    block
        .value
        .founded
        .as_ref()
        .is_some_and(|founded| founded.value)
}

/// `founded` written `true` alone: a report says the cluster was founded,
/// and nothing says it was not -- its absence is "not known".
fn reported_true(path: &str, block: &Spanned<SiteCluster>) -> Result<(), Error> {
    match &block.value.founded {
        Some(founded) if !founded.value => Err(refused(
            path,
            at(founded),
            "sites.cluster.founded",
            (
                "a cluster said not founded",
                "`true`, as the operator's console writes it from a member's report, or nothing",
            ),
            "false".to_owned(),
            "no member reports a cluster not founded: whether it was is not known until one \
             reports it founded. Take `founded` out",
        )),
        _ => Ok(()),
    }
}

/// A member is one machine: a class's machines are many, which a voter of
/// etcd cannot be, and a pair is two machines of one entry.
fn single(path: &str, named: &Spanned<String>, entry: &Entry) -> Result<(), Error> {
    if entry.instances.value == Instances::One {
        return Ok(());
    }
    Err(refused(
        path,
        at(named),
        "sites.cluster.machines",
        (
            "a member that is not one machine",
            "a machine of `instances: one`",
        ),
        format!("{:?}, of {:?}", named.value, entry.instances.value),
        "each member is a voter of the cluster's etcd, known by its name and its address: a \
         class's machines are any number of one image, and a pair is two machines under one \
         name. Name a machine of `instances: one`",
    ))
}

/// A member is at the cluster's site: a cluster never spans sites (Q-361).
fn at_its_site(
    project: &Project,
    path: &str,
    site: &str,
    named: &Spanned<String>,
    entry: &Entry,
) -> Result<(), Error> {
    let its = project.site_of(path, entry)?;
    if its.is_none_or(|its| its.name.value == site) {
        return Ok(());
    }
    Err(refused(
        path,
        at(named),
        "sites.cluster.machines",
        (
            "a member at another site",
            "a machine at the cluster's site",
        ),
        format!(
            "{:?}, at {:?}",
            named.value,
            its.map_or("", |its| its.name.value.as_str())
        ),
        "a cluster never spans sites (Q-361): etcd over a WAN is slow, and without quorum \
         where the sites part. Each site runs a cluster of its own",
    ))
}

/// One voter, or three to [`MOST_VOTERS`]: never two, which lose their
/// quorum with either (roadmap M5.14), and never more than seven, until
/// agents are built (roadmap M16.5).
fn voters(path: &str, block: &Spanned<SiteCluster>) -> Result<(), Error> {
    let count = block.value.machines.len();
    if runs(count) {
        return Ok(());
    }
    let location = block.value.machines.last().map_or_else(|| at(block), at);
    let remedy = match count {
        0 => "name the machines that run it, or take the block out",
        2 => {
            "two servers lose etcd's quorum when either fails, as one does, and fail twice as \
             often; there is no witness (the owner, 2026-12-06). Run one server, or three"
        }
        _ => {
            "a cluster has at most seven voters, the most etcd recommends: every voter more is \
             one more every write waits for, and the machines beyond the voters join as agents, \
             which are not built yet (roadmap M16.5). Run seven servers at most"
        }
    };
    Err(refused(
        path,
        location,
        "sites.cluster.machines",
        (
            "a cluster of a size that cannot keep its quorum as well as a smaller one",
            "one machine, or three to seven",
        ),
        format!("{count} machines"),
        remedy,
    ))
}

/// Each member of each site's cluster told of it, once every machine of the
/// project is assembled: its network, every member's address on it and its
/// own -- and each member held to what a member keeps. A cluster one of
/// whose members' files is refused, by its name in `refused`, is told to
/// none of them ([`super::assemble_without`]).
///
/// # Errors
///
/// [`Error::Invalid`] at the block in the project file `path`: a member not
/// read with the others, one that has no pool, members that share no network
/// at static addresses, a network written that is one consequence or none of
/// theirs, or a network within the pods' or the services' addresses;
/// [`crate::choices::Unwritten`] naming every site whose members share
/// several networks and whose block names none -- which [`unwritten`] asks
/// before, with the project's other choices, so that it is said here only
/// of members assembled otherwise than their files foretold.
pub(super) fn clustered(
    project: &Project,
    path: &str,
    machines: &mut [(&Entry, String, Config)],
    refused: &BTreeSet<String>,
) -> Result<(), Error> {
    let Given {
        objects,
        kept: entries,
        secrets,
        generations,
    } = given(project, path, &project.generations)?;
    let mut missing = Vec::new();
    for (index, site) in project.sites.iter().enumerate() {
        let Some(block) = site.cluster.as_ref().filter(|block| {
            !block
                .value
                .machines
                .iter()
                .any(|named| refused.contains(&named.value))
        }) else {
            continue;
        };
        let mut members = Vec::with_capacity(block.value.machines.len());
        for named in &block.value.machines {
            let config = machines
                .iter()
                .find(|(entry, _, _)| entry.name.value == named.value)
                .map(|(_, _, config)| config)
                .ok_or_else(|| {
                    super::refused(
                        path,
                        at(named),
                        "sites.cluster.machines",
                        (
                            "a member read without the others",
                            "every member of the cluster read together",
                        ),
                        format!("{:?}", named.value),
                        "what a member is told of its cluster is every member's address: \
                         read the whole project",
                    )
                })?;
            kept(path, named, config)?;
            members.push((named, config));
        }
        let Some((network, network_at)) =
            network(path, (index, site), block, &members, &mut missing)?
        else {
            continue;
        };
        outside_the_pods(project, path, block)?;
        let addresses: Vec<Member> = members
            .iter()
            .map(|(named, config)| Member {
                name: named.value.clone(),
                address: fixed(config, network)
                    .map_or_else(String::new, |address| address.to_string()),
            })
            .collect();
        let network = network.to_owned();
        for (_, _, config) in machines.iter_mut() {
            let Some(own) = addresses
                .iter()
                .find(|member| member.name == config.name.value)
            else {
                continue;
            };
            config.cluster = Some(Cluster {
                name: site.name.value.clone(),
                network: network.clone(),
                network_at,
                members: addresses.clone(),
                founded: reported(block),
                founded_at: block.value.founded.as_ref().map(at),
                address: own.address.clone(),
                entered: at(block),
                members_at: block.value.machines.first().map(at),
                objects: objects.clone(),
                secrets: secrets.clone(),
                generations: generations.clone(),
            });
            config.from_the_project.extend(secrets.iter().map(|named| {
                crate::project::FromTheProject {
                    at: named.at,
                    field: named.field.path(),
                    written: named.field.path(),
                }
            }));
            if let Some(published) = &mut config.published {
                published.entries = entries.clone();
            }
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(crate::choices::Unwritten { missing }.at())
    }
}

/// What a member keeps: a pool for etcd's data. Its vault, which the
/// cluster's entry is read from at every start, is held as every machine's
/// that reads from one (`coherence::vault`).
fn kept(path: &str, named: &Spanned<String>, config: &Config) -> Result<(), Error> {
    let refusal = |(problem, expected): (&str, &str), found: String, remedy: &str| {
        refused(
            path,
            at(named),
            "sites.cluster.machines",
            (problem, expected),
            found,
            remedy,
        )
    };
    if config.state_holder().is_none() {
        return Err(refusal(
            (
                "a member without a pool that holds its state",
                "a machine with a pool, or of several the one that `holds: [state]`",
            ),
            format!("{:?}", named.value),
            "a member keeps etcd's data, the cluster's state, on its pool: a member that lost \
             it at a start is a voter the others no longer know. Give it a pool",
        ));
    }
    Ok(())
}

/// A member's static address on `network`, without the prefix length: none
/// where it is not on it, or takes its address by DHCP or a session.
fn fixed(config: &Config, network: &str) -> Option<std::net::Ipv4Addr> {
    let on = config
        .networks
        .iter()
        .find(|there| there.name.value == network)?;
    on.address
        .value
        .fixed()
        .map(crate::schema::networks::Fixed::host)
}

/// The networks every member is on at a static address, in the first
/// member's order: `fixed` each member's.
fn shared<'n>(fixed: &[Vec<&'n str>]) -> Vec<&'n str> {
    fixed
        .first()
        .into_iter()
        .flatten()
        .copied()
        .filter(|network| fixed.iter().all(|on| on.contains(network)))
        .collect()
}

/// The network the members speak on, and whether the block writes it: the
/// one they share at static addresses, or the one written among several --
/// none where they share several and the block names none, which is added
/// to `missing`, the choice of the site at its index in the project's.
fn network<'c>(
    path: &str,
    (index, site): (usize, &super::Site),
    block: &Spanned<SiteCluster>,
    members: &[(&Spanned<String>, &'c Config)],
    missing: &mut Vec<crate::choices::Missing>,
) -> Result<Option<(&'c str, Option<Location>)>, Error> {
    let fixed: Vec<Vec<&'c str>> = members
        .iter()
        .map(|(_, config)| {
            config
                .networks
                .iter()
                .filter(|on| on.address.value.fixed().is_some())
                .map(|on| on.name.value.as_str())
                .collect()
        })
        .collect();
    let shared = shared(&fixed);
    let listed = || {
        shared
            .iter()
            .map(|network| format!("{network:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    match (&block.value.advertised_on, shared.as_slice()) {
        (_, []) => Err(refused(
            path,
            at(block),
            "sites.cluster.machines",
            (
                "members that share no network at static addresses",
                "a network every member is on, each at an address of its own",
            ),
            "none".to_owned(),
            "etcd's voters and the API servers know each other by their addresses, which a \
             lease could move: put every member on one network, each at an address written \
             or derived from its name",
        )),
        (None, [one]) => Ok(Some((one, None))),
        (None, several) => {
            missing.push(asked(path, (index, site), block, several));
            Ok(None)
        }
        (Some(written), [one]) => Err(refused(
            path,
            at(written),
            "sites.cluster.advertised_on",
            (
                "a choice written where it does not apply: the members share one network",
                "no `advertised_on:`: the one network they share is the cluster's",
            ),
            format!("{:?}, where {one:?} is the only one", written.value),
            "the members share one network at static addresses, and that is the cluster's: take \
             `advertised_on:` out",
        )),
        (Some(written), several) => several
            .iter()
            .find(|network| **network == written.value)
            .map(|network| Some((*network, Some(at(written)))))
            .ok_or_else(|| {
                refused(
                    path,
                    at(written),
                    "sites.cluster.advertised_on",
                    (
                        "a network not every member is on at a static address",
                        "one of the networks they share",
                    ),
                    format!("{:?}; they share {}", written.value, listed()),
                    "name a network every member is on, each at an address of its own",
                )
            }),
    }
}

/// The choice of the network a site's cluster speaks on, among the
/// `several` its members share at static addresses, not written in its
/// `block` of the project file `path`: the site's at its index in the
/// project's, nothing recommended.
fn asked(
    path: &str,
    (index, site): (usize, &super::Site),
    block: &Spanned<SiteCluster>,
    several: &[&str],
) -> crate::choices::Missing {
    let after = block
        .value
        .machines
        .iter()
        .map(|named| named.defined.line())
        .chain([block.defined.line()])
        .max()
        .unwrap_or_default();
    let indent =
        " ".repeat(usize::try_from(block.defined.column().saturating_sub(1)).unwrap_or_default());
    let listed: Vec<String> = several
        .iter()
        .map(|network| format!("{network:?}"))
        .collect();
    crate::choices::Missing {
        path: path.to_owned(),
        field: "sites.cluster.advertised_on".to_owned(),
        after,
        replaces: None,
        text: format!(
            "{indent}advertised_on: {NETWORK}  # one of {}: the network the members know each \
             other by",
            several.join(", ")
        ),
        recommended: None,
        why: format!(
            "the members of {}'s cluster share several networks at static addresses -- {} -- \
             and which one etcd and the API servers speak on, and the pods' tunnels cross, is \
             the operator's to choose: two may rightly choose apart, by what each network \
             carries and how fast it is (decision 0100)",
            site.name.value,
            listed.join(", ")
        ),
        command: format!(
            "atomos site set {} cluster.advertised_on={NETWORK}",
            site.name.value
        ),
        fill: crate::choices::Fill::ClusterNetwork(
            index,
            several
                .first()
                .map_or_else(String::new, |first| (*first).to_owned()),
        ),
    }
}

/// Each site's cluster whose members share several networks at static
/// addresses and whose block names none, added to `missing` with the
/// project's other choices not written (S-CLASS-7): asked of the machines
/// `read` of the project file `project_path` -- each its entry, its file's
/// path and the file read -- before any is assembled, from the networks
/// each member is to be on at a static address. A cluster some member of
/// which is not read is asked nothing here: where the members are
/// assembled, it is refused ([`clustered`]).
///
/// # Errors
///
/// [`Error::Invalid`] at a member's address that assembling it refuses: an
/// address written that is no host of its network's range, or no address,
/// or a network with no host left for one derived from a name.
pub(crate) fn unwritten(
    project: &Project,
    project_path: &str,
    read: &[(&Entry, String, ImageFile)],
    missing: &mut Vec<crate::choices::Missing>,
) -> Result<(), Error> {
    let is_read = |named: &Spanned<String>| {
        read.iter()
            .any(|(entry, ..)| entry.name.value == named.value)
    };
    let asked_of: Vec<(usize, &super::Site, &Spanned<SiteCluster>)> = project
        .sites
        .iter()
        .enumerate()
        .filter_map(|(index, site)| Some((index, site, site.cluster.as_ref()?)))
        .filter(|(_, _, block)| {
            block.value.advertised_on.is_none() && block.value.machines.iter().all(is_read)
        })
        .collect();
    if asked_of.is_empty() {
        return Ok(());
    }
    let attached: Vec<(&Entry, &[Attachment])> = read
        .iter()
        .map(|(entry, _, machine)| (*entry, machine.networks.as_slice()))
        .collect();
    let named = super::network_plan::addresses_from_names(project, project_path, &attached)?;
    for (index, site, block) in asked_of {
        // In the block's order, as its members are assembled.
        let mut fixed = Vec::with_capacity(block.value.machines.len());
        for member in &block.value.machines {
            for (machine, from_names) in read
                .iter()
                .zip(&named)
                .filter(|((entry, ..), _)| entry.name.value == member.value)
            {
                fixed.push(at_fixed_addresses(project, machine, from_names)?);
            }
        }
        if let several @ [_, _, ..] = shared(&fixed).as_slice() {
            missing.push(asked(project_path, (index, site), block, several));
        }
    }
    Ok(())
}

/// The networks the machine `read` is to be on at a static address, in its
/// file's order, as assembling it puts its addresses: one of `from_names`,
/// derived from its name, or the address its attachment writes or its
/// network's range gives its provider.
fn at_fixed_addresses<'r>(
    project: &Project,
    (entry, path, file): &'r (&Entry, String, ImageFile),
    from_names: &[super::network_plan::FromAName],
) -> Result<Vec<&'r str>, Error> {
    let many = entry.instances.value == Instances::Many;
    let mut on = Vec::new();
    for (index, attachment) in file.networks.iter().enumerate() {
        let fixed = if from_names.iter().any(|from| from.attachment == index) {
            true
        } else {
            project
                .network(&attachment.network.value)
                .map(|declared| super::assemble::address(declared, path, attachment, many))
                .transpose()?
                .is_some_and(|address| address.value.fixed().is_some())
        };
        if fixed {
            on.push(attachment.network.value.as_str());
        }
    }
    Ok(on)
}

/// No network of the project within the pods' or the services' addresses,
/// which every member routes to itself or its peers.
fn outside_the_pods(
    project: &Project,
    path: &str,
    block: &Spanned<SiteCluster>,
) -> Result<(), Error> {
    for declared in &project.networks {
        let Some(range) = declared
            .range
            .as_ref()
            .and_then(|range| parse_cidr(&range.value).map(|parsed| (range, parsed)))
        else {
            continue;
        };
        for (written, kept, what) in [
            (POD_RANGE, POD_PREFIX, "pods'"),
            (SERVICE_RANGE, SERVICES, "services'"),
        ] {
            if range.1.network().overlaps(kept) {
                return Err(refused(
                    path,
                    at(block),
                    "sites.cluster",
                    (
                        "a cluster beside a network within its own addresses",
                        "networks outside 10.42.0.0/16 and 10.43.0.0/16",
                    ),
                    format!(
                        "{:?}, {}, within the {what} {written}",
                        declared.name.value, range.0.value
                    ),
                    "a member routes the pods' and the services' addresses to itself and its \
                     peers, and a network among them could not be reached from it: give the \
                     network another range",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{POD_PREFIX, POD_RANGE, SERVICE_RANGE, SERVICES, clustered};
    use crate::error::Error;
    use crate::schema::networks::{Fixed, parse_cidr};

    /// A site's cluster of three on `lab` and `storage`, `advertised` its
    /// block's last line.
    fn cluster_on_two_networks(advertised: &str) -> String {
        format!(
            "name: lab\nsites:\n  - name: lab\n    timezone: UTC\n    people: 10\n    cluster:\n      \
             machines: [node1, node2, node3]\n{advertised}networks:\n  - name: lab\n    range: \
             10.9.1.0/24\n    internet: none\n  - name: storage\n    range: 10.9.2.0/24\n    \
             internet: none\nmachines:\n  - name: node1\n    instances: one\n  - name: node2\n    \
             instances: one\n  - name: node3\n    instances: one\n"
        )
    }

    /// A member's file, on both networks at the host `last` of each.
    fn on_both_networks(last: u8) -> String {
        format!(
            "target: vm\nnetworks:\n  - network: lab\n    address: 10.9.1.{last}\n  - network: \
             storage\n    address: 10.9.2.{last}\npools:\n  - name: data\n    capacity: 8GiB\n    \
             disks: 1\n    encrypted: true\nvault:\n  unlock: hypervisor\nacknowledge:\n  - \
             warning: pool-without-integrity\n    subject: data\n    because: the hypervisor \
             keeps the disk on redundant storage\n"
        )
    }

    /// Verifies: S-CLASS-7. Technique: one case. Oracle: specification.
    ///
    /// Where members reach their assembly with several networks shared and
    /// none named -- which the project's choices ask first, with the
    /// others -- the cluster asks it again, rather than pick one.
    #[test]
    fn several_networks_reached_unasked_are_asked_where_the_members_are_assembled() {
        let files = [
            on_both_networks(11),
            on_both_networks(12),
            on_both_networks(13),
        ];
        let machines: Vec<(&str, String, &str)> = ["node1", "node2", "node3"]
            .into_iter()
            .zip(&files)
            .map(|(name, file)| (name, format!("{name}.atomos.yaml"), file.as_str()))
            .collect();
        let given: Vec<(&str, &str, &str)> = machines
            .iter()
            .map(|(name, path, file)| (*name, path.as_str(), *file))
            .collect();
        // Assembled with the network named, then asked of a project that
        // names none.
        let named = cluster_on_two_networks("      advertised_on: lab\n");
        let configs = crate::recommended::assembled(crate::project::FILE, &named, &given);
        let project = crate::project::read(crate::project::FILE, &cluster_on_two_networks(""));
        assert!(configs.is_ok() && project.is_ok());
        for (configs, project) in configs.into_iter().zip(project) {
            let mut assembled: Vec<_> = project
                .machines
                .iter()
                .zip(configs)
                .map(|(entry, config)| (entry, entry.file(), config))
                .collect();
            let refusal = clustered(
                &project,
                crate::project::FILE,
                &mut assembled,
                &std::collections::BTreeSet::new(),
            );
            assert!(matches!(
                &refusal,
                Err(Error::Unwritten(unwritten))
                    if unwritten.missing.iter().map(|missing| missing.field.as_str())
                        .eq(["sites.cluster.advertised_on"])
            ));
        }
    }

    #[test]
    fn the_ranges_said_are_the_ranges_compared() {
        assert_eq!(parse_cidr(POD_RANGE).map(Fixed::network), Some(POD_PREFIX));
        assert_eq!(
            parse_cidr(SERVICE_RANGE).map(Fixed::network),
            Some(SERVICES)
        );
    }
}

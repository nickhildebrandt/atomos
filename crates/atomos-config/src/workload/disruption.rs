// SPDX-License-Identifier: Apache-2.0

//! How a set of copies meets the loss of a machine and a drain (roadmap
//! M5.12; research `stateless-ha.md` §2.1, §2.5, §3.5; the owner, by voice,
//! 2026-12-20 about 02:15): one derivation from what a set is, how many
//! copies it has and whether it may run on more than one machine, to how it
//! is spread, how many of it a drain may take at once, and how long its
//! copies wait for a machine found lost -- the same for a container
//! workload, a set of virtual machines and atomos's own services, none of
//! it a setting (Q-361: no replication settings).
//!
//! **What a set is follows from what is written** ([`SetKind`], §2.1;
//! decision 0100: a consequence, printed by `validate`, never a field).
//! Copies any of which stands in for another are *interchangeable*, as a
//! Deployment's are; copies each of which carries a fact of its own -- an
//! address, a member's name in its application's cluster -- are *ordinal*,
//! a `StatefulSet`'s members. One copy that keeps its volume on its machine
//! is neither: an acknowledged local volume (§2.3, §2.4; the owner,
//! 2026-12-18 about 18:05), which no other copy stands in for and no
//! application of several holds up, and whose controller no decision has
//! chosen yet (roadmap M19.29). What runs them is a container or an atomos
//! virtual machine ([`Runtime`]).
//!
//! **The table** (the manual's "Workloads and the entries that keep their
//! data", which the tests hold it to), for a set whose copies may run on
//! several machines:
//!
//! | | interchangeable containers | interchangeable virtual machines | ordinal | one copy keeping its volume |
//! | --- | --- | --- | --- | --- |
//! | spread | `topologySpreadConstraints` over `kubernetes.io/hostname`, `maxSkew: 1`, `ScheduleAnyway` | the same, in the instances' template | `podAntiAffinity` required per hostname | where its volume is: none written |
//! | budget | `maxUnavailable: 1` | an integer `minAvailable` of its copies less one | as its runtime's | as its runtime's |
//! | tolerations | `not-ready` and `unreachable`, `NoExecute`, [`NODE_LOSS_TOLERATION`] | the same | Kubernetes' default: none written | the same |
//!
//! - **Spread as a preference** ([`Spread::Preferred`]): with
//!   `DoNotSchedule`, a lost machine stays a topology domain that holds
//!   none of the set, so a replacement on a survivor would pass the skew
//!   and is never scheduled (§3.5, E5: Pending for four minutes and more,
//!   "2 node(s) didn't match pod topology spread constraints").
//!   `ScheduleAnyway` keeps the spread a score and lets it run (E6: Ready
//!   88 s after the loss). Over one machine it is met as it stands.
//! - **One away at a time** ([`Budget`]): a drain evicts one copy of a set
//!   and waits for its replacement to be ready before the next. A virtual
//!   machine's instance has no `/scale` that a budget's percentage or its
//!   `maxUnavailable` could be reckoned against, so its budget is the
//!   integer of copies that must stay (`kubevirt-sources` §8). A copy that
//!   is not ready serves nothing and is never what holds a drain:
//!   `unhealthyPodEvictionPolicy: AlwaysAllow`. A set of one is never held
//!   by its budget -- `maxUnavailable: 1` admits its one copy, a
//!   `minAvailable` of none likewise -- and pauses while it is started
//!   anew, which the plan shows beforehand (the owner, 2026-12-20 about
//!   02:35).
//! - **Replaced after 30 s** ([`Tolerations::NodeLoss`]): a replaceable
//!   copy on a machine found lost -- after Kubernetes' own detection, which
//!   stays at k3s's default (F4: "a good default; upstream has a reason")
//!   -- is replaced 30 s later, about 85 s after the loss (E6). An ordinal
//!   member is never moved by itself (F3): the survivors of its
//!   application carry the service, and it returns with its machine or
//!   after `atomos machine out-of-service` (roadmap M5.118). A copy keeping
//!   its volume waits for its machine: a restore elsewhere is a deliberate
//!   step (§2.4).
//! - **Never more members than machines** ([`fits`]): members kept apart by
//!   a required anti-affinity past the machines' count would never start,
//!   so `validate` refuses such a set.
//!
//! **A set that may run on one machine alone** ([`Eligible::One`]) -- the
//! plane's services on the plane's machine, a workload with its volume on
//! one, every set of a cluster of one server (Q-580) -- has no other
//! machine to be replaced on. A budget would hold a drain of that machine
//! for ever: its first eviction's replacement could start nowhere, and the
//! budget would then admit none. So it is given none, and stops with its
//! machine -- in a drain or a loss -- until the machine returns, which a
//! drain's plan shows beforehand; and its copies keep Kubernetes' default
//! tolerations, as they could start nowhere else (D-20261226-1644; the
//! coordinator's ruling of 2026-12-29, a departure from the brief that
//! REQ-CLUSTER-103 and -104 state). `validate` says that once.
//!
//! **The two halves** a set's objects carry: [`Disruption::scheduling`],
//! the half of a pod's template -- a Deployment's, a `StatefulSet`'s, a
//! virtual machine instance's (roadmap M11.4 applies it there) -- and
//! [`Disruption::budget_object`], its `PodDisruptionBudget`. The budget is
//! also one number ([`Budget::max_unavailable`]): the most copies of the set
//! that a planned operation may take out of service at once, which no plan
//! may pass, since the Eviction API refuses what the budget does not admit.

use std::fmt;
use std::num::NonZeroU32;

use serde::Serialize;

use super::objects::{Affinity, HOSTNAME_LABEL, Metadata, NodeAffinity, Selected, Selector};
use super::{Copies, Running};
use crate::error::{Error, Location};

/// How long a replaceable copy waits for a machine found not ready or
/// unreachable before it is evicted and replaced elsewhere, in seconds (the
/// owner, 2026-12-20 about 02:15): against Kubernetes' default of 300.
pub const NODE_LOSS_TOLERATION: u64 = 30;

/// The taints Kubernetes' node lifecycle controller gives a machine found
/// lost, with the effect that evicts what does not tolerate them.
pub const NODE_LOSS_TAINTS: [&str; 2] = [
    "node.kubernetes.io/not-ready",
    "node.kubernetes.io/unreachable",
];

/// What runs a set's copies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Runtime {
    /// A container, from an image pinned by its digest.
    Container,
    /// An atomos virtual machine, an instance of a `vm` machine of the
    /// project (decision 0377).
    VirtualMachine,
}

/// What a set of copies is (research `stateless-ha.md` §2.1): a
/// consequence of what is written, never a field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SetKind {
    /// Copies any of which stands in for another.
    Interchangeable(Runtime),
    /// Copies each of which carries a fact of its own: its address, its
    /// member's name in its application's cluster.
    Ordinal(Runtime),
    /// One copy that keeps its volume on its machine: an acknowledged
    /// local volume (§2.3, §2.4), which no other copy stands in for and no
    /// application of several holds up.
    LocalVolume(Runtime),
}

impl SetKind {
    /// What runs its copies.
    #[must_use]
    pub const fn runtime(self) -> Runtime {
        match self {
            Self::Interchangeable(runtime)
            | Self::Ordinal(runtime)
            | Self::LocalVolume(runtime) => runtime,
        }
    }

    /// The Kubernetes kind that holds it (§2.1's table): a Deployment, a
    /// `VirtualMachineInstanceReplicaSet` per image digest, a `StatefulSet`,
    /// or a `VirtualMachine` for each ordinal member -- none for a copy
    /// keeping its volume, whose controller no decision has chosen yet
    /// (roadmap M19.29).
    #[must_use]
    pub const fn controller(self) -> Option<&'static str> {
        match self {
            Self::Interchangeable(Runtime::Container) => Some(super::objects::DEPLOYMENT),
            Self::Interchangeable(Runtime::VirtualMachine) => {
                Some("VirtualMachineInstanceReplicaSet")
            }
            Self::Ordinal(Runtime::Container) => Some("StatefulSet"),
            Self::Ordinal(Runtime::VirtualMachine) => Some("VirtualMachine"),
            Self::LocalVolume(_) => None,
        }
    }
}

impl fmt::Display for SetKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let runtime = match self.runtime() {
            Runtime::Container => "container",
            Runtime::VirtualMachine => "virtual machine",
        };
        let (class, controller, each) = match (self, self.controller()) {
            (Self::Interchangeable(_), Some(controller)) => ("interchangeable", controller, ""),
            (Self::Ordinal(Runtime::VirtualMachine), Some(controller)) => {
                ("ordinal", controller, " for each member")
            }
            (Self::Ordinal(_), Some(controller)) => ("ordinal", controller, ""),
            // A copy keeping its volume, which no controller holds yet.
            _ => return write!(formatter, "one {runtime} keeping its volume on its machine"),
        };
        write!(formatter, "{class} {runtime}s, a {controller}{each}")
    }
}

/// Whether a set's copies may run on one machine alone or on several: the
/// machines its placement names, or else the members of the cluster that
/// spreads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Eligible {
    /// One machine alone: the plane's, the one its volume is on, the one
    /// server of its cluster.
    One,
    /// Several, or as many as the cluster has where no cluster is known.
    Several,
}

impl Eligible {
    /// Where the copies of a set may run on `machines` -- the machines its
    /// placement names, or else its cluster's members: none where no site
    /// has a cluster, which runs nothing yet and is reckoned as several.
    #[must_use]
    pub const fn of(machines: usize) -> Self {
        if machines == 1 {
            Self::One
        } else {
            Self::Several
        }
    }
}

/// How a set's copies are spread over the machines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Spread {
    /// One copy a machine as far as the machines allow, never left
    /// unscheduled for want of one: `topologySpreadConstraints` over the
    /// machines' names, `maxSkew: 1`, `whenUnsatisfiable: ScheduleAnyway`.
    Preferred,
    /// Never two members on one machine: `podAntiAffinity` required over
    /// the machines' names.
    Apart,
    /// Where its volume is, its one copy with it: by the volume's own node
    /// affinity, nothing written in the pod.
    WithItsVolume,
}

impl fmt::Display for Spread {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Preferred => {
                "one copy a machine as far as the machines allow, and never left unscheduled \
                 for want of one (topologySpreadConstraints over kubernetes.io/hostname, \
                 maxSkew 1, ScheduleAnyway)"
            }
            Self::Apart => {
                "never two members on one machine (podAntiAffinity required over \
                 kubernetes.io/hostname)"
            }
            Self::WithItsVolume => {
                "where its volume is, its one copy with it (the volume's own node affinity; \
                 nothing written in the pod)"
            }
        })
    }
}

/// How many of a set a drain may take at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Budget {
    /// One: `maxUnavailable: 1`, which a controller with `/scale` -- a
    /// Deployment, a `StatefulSet` -- is reckoned against.
    OneUnavailable,
    /// One: an integer `minAvailable` of its copies less one, as a virtual
    /// machine instance has no `/scale` (`kubevirt-sources` §8).
    AllButOne {
        /// Its copies.
        copies: NonZeroU32,
    },
    /// Every copy at once, and no `PodDisruptionBudget`: a set that may run
    /// on one machine alone, whose drain is its pause.
    Unbounded,
}

impl Budget {
    /// The most copies of the set a planned operation may take out of
    /// service at once -- what the Eviction API admits, and the bound of
    /// every plan's schedule (roadmap M16.2, M16.9) -- or none, where every
    /// copy may go at once.
    #[must_use]
    pub const fn max_unavailable(self) -> Option<u32> {
        match self {
            Self::OneUnavailable => Some(1),
            Self::AllButOne { copies } => Some(copies.get() - minimum_available(copies)),
            Self::Unbounded => None,
        }
    }

    /// What its `PodDisruptionBudget` bounds: none where it has none.
    #[must_use]
    pub const fn bound(self) -> Option<Bound> {
        match self {
            Self::OneUnavailable => Some(Bound::MaxUnavailable(1)),
            Self::AllButOne { copies } => Some(Bound::MinAvailable(minimum_available(copies))),
            Self::Unbounded => None,
        }
    }
}

/// `copies` less one.
const fn minimum_available(copies: NonZeroU32) -> u32 {
    copies.get() - 1
}

impl fmt::Display for Budget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bound = match self.bound() {
            Some(Bound::MaxUnavailable(most)) => format!("maxUnavailable {most}"),
            Some(Bound::MinAvailable(least)) => format!("minAvailable {least}"),
            None => return formatter.write_str("no PodDisruptionBudget"),
        };
        write!(
            formatter,
            "one copy away at a time in a drain, the next once its replacement is ready \
             (PodDisruptionBudget {bound})"
        )
    }
}

/// How long a set's copies wait for a machine found lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tolerations {
    /// [`NODE_LOSS_TOLERATION`]: replaced elsewhere once that passed.
    NodeLoss,
    /// Kubernetes' default, none written: never moved by itself.
    KubernetesDefault,
}

/// How a set meets the loss of a machine and a drain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Disruption {
    /// How its copies are spread.
    pub spread: Spread,
    /// How many of them a drain may take at once.
    pub budget: Budget,
    /// How long they wait for a machine found lost.
    pub tolerations: Tolerations,
}

/// How a set of `kind` with `copies` copies, that may run on the machines
/// `eligible` says, meets the loss of a machine and a drain: the one
/// derivation (the module's table).
#[must_use]
pub const fn of(kind: SetKind, copies: NonZeroU32, eligible: Eligible) -> Disruption {
    let spread = match kind {
        SetKind::Interchangeable(_) => Spread::Preferred,
        SetKind::Ordinal(_) => Spread::Apart,
        SetKind::LocalVolume(_) => Spread::WithItsVolume,
    };
    let (budget, tolerations) = match (eligible, kind) {
        (Eligible::One, _) => (Budget::Unbounded, Tolerations::KubernetesDefault),
        (Eligible::Several, SetKind::Interchangeable(runtime)) => {
            (one_at_a_time(runtime, copies), Tolerations::NodeLoss)
        }
        (Eligible::Several, SetKind::Ordinal(runtime) | SetKind::LocalVolume(runtime)) => (
            one_at_a_time(runtime, copies),
            Tolerations::KubernetesDefault,
        ),
    };
    Disruption {
        spread,
        budget,
        tolerations,
    }
}

/// One copy at a time, as Kubernetes can reckon it for `runtime`.
const fn one_at_a_time(runtime: Runtime, copies: NonZeroU32) -> Budget {
    match runtime {
        Runtime::Container => Budget::OneUnavailable,
        Runtime::VirtualMachine => Budget::AllButOne { copies },
    }
}

/// A workload's set: what it is, the line that makes it so, its fewest
/// copies, the machines it may run on, the volume it keeps where it keeps
/// one, and how it meets a disruption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Derived {
    /// What it is.
    pub kind: SetKind,
    /// The line it follows from: its fewest copies, or the volume it
    /// mounts.
    pub from: Location,
    /// The field of that line.
    pub field: &'static str,
    /// Its fewest copies.
    pub fewest: NonZeroU32,
    /// Whether it may run on one machine alone, or on several.
    pub eligible: Eligible,
    /// The volume its one copy keeps on its machine, where it mounts one.
    pub volume: Option<String>,
    /// How it meets a disruption.
    pub disruption: Disruption,
}

/// The set of `running`, a container workload: interchangeable where it
/// writes its copies, its one copy keeping its volume on its machine where
/// it mounts one; none where its copies are not written, which
/// [`super::choices`] refuses.
#[must_use]
pub fn derived(running: &Running<'_>) -> Option<Derived> {
    let (kind, fewest, (from, field), volume) = match &running.copies {
        Copies::Bounded { least, .. } => (
            SetKind::Interchangeable(Runtime::Container),
            least.0,
            (least.1, "workloads.minimum_replicas"),
            None,
        ),
        Copies::One { volume, at } => (
            SetKind::LocalVolume(Runtime::Container),
            1,
            (*at, "workloads.mounts.volume"),
            Some(volume.clone()),
        ),
        Copies::Unwritten => return None,
    };
    // A written count of none is refused where it is read.
    let fewest = NonZeroU32::new(fewest)?;
    Some(Derived {
        kind,
        from,
        field,
        fewest,
        eligible: running.eligible,
        volume,
        disruption: of(kind, fewest, running.eligible),
    })
}

impl Derived {
    /// What `validate` prints of the set, aspect by aspect: what it is, how
    /// it is spread, and -- on several machines -- what a drain and the loss
    /// of a machine do to it, or -- on one machine alone -- once, that it
    /// stops with its machine.
    #[must_use]
    pub fn said(&self) -> Vec<(&'static str, String)> {
        let mut said = vec![
            ("set", self.what()),
            ("spread", self.disruption.spread.to_string()),
        ];
        match self.eligible {
            Eligible::One => said.push((
                "with its machine",
                format!(
                    "it stops with its one machine, in a drain or a loss, and starts again when \
                     the machine returns, which a drain's plan shows beforehand ({}; \
                     Kubernetes' default tolerations)",
                    self.disruption.budget
                ),
            )),
            Eligible::Several => {
                said.push(("disruption budget", self.drained()));
                said.push(("machine lost", self.lost()));
            }
        }
        said
    }

    /// What the set is.
    fn what(&self) -> String {
        let what = match self.kind {
            SetKind::Interchangeable(_) => "any copy stands in for another",
            SetKind::Ordinal(_) => {
                "each member carries a fact of its own, and none stands in for another"
            }
            SetKind::LocalVolume(_) => {
                "no other copy stands in for it, and its objects wait for the volume's claim \
                 (roadmap M19.29)"
            }
        };
        match &self.volume {
            Some(volume) => format!("{}: the volume {volume}; {what}", self.kind),
            None => format!("{}: {what}", self.kind),
        }
    }

    /// What a drain of one of its several machines does to it.
    fn drained(&self) -> String {
        let budget = self.disruption.budget;
        match (self.kind, self.fewest.get()) {
            (SetKind::LocalVolume(_), _) => format!(
                "{budget}; a drain of its machine stops it until it starts again where its \
                 volume is, which the plan shows beforehand"
            ),
            (_, 1) => format!(
                "{budget}; while it runs one copy, a drain stops it until it is started on \
                 another machine, which the plan shows beforehand"
            ),
            _ => budget.to_string(),
        }
    }

    /// What the loss of one of its several machines does to it.
    fn lost(&self) -> String {
        match (self.disruption.tolerations, self.kind) {
            (Tolerations::NodeLoss, _) => format!(
                "its copies there are started elsewhere {NODE_LOSS_TOLERATION} s after the \
                 machine is found lost, about {} s after the loss (not-ready and unreachable \
                 tolerated {NODE_LOSS_TOLERATION} s)",
                super::objectives::DETECTION.get() / 1000
            ),
            (Tolerations::KubernetesDefault, SetKind::LocalVolume(_)) => {
                "its one copy waits for its machine, where its volume is: a restore elsewhere is \
                 a deliberate step (Kubernetes' default tolerations)"
                    .to_owned()
            }
            (Tolerations::KubernetesDefault, _) => {
                "an ordinal member is not moved by itself: it returns with its machine, or after \
                 `atomos machine out-of-service` (roadmap M5.118) (Kubernetes' default \
                 tolerations)"
                    .to_owned()
            }
        }
    }
}

/// Whether `set`, of `file`, fits the `machines` it may run on: an ordinal
/// set's members are kept apart by a required anti-affinity, so one past
/// the machines' count would never start. None are known where no site has
/// a cluster, which runs nothing yet.
///
/// # Errors
///
/// [`Error::Invalid`] at the line the set follows from where an ordinal
/// set has more members than its machines, naming both and the two ways
/// out: fewer members, or more machines.
pub fn fits(set: &Derived, machines: usize, file: &str) -> Result<(), Error> {
    let members = set.fewest.get();
    let crowded = matches!(set.kind, SetKind::Ordinal(_))
        && machines != 0
        && u32::try_from(machines).is_ok_and(|machines| members > machines);
    if !crowded {
        return Ok(());
    }
    Err(super::invalid(
        file,
        set.from,
        set.field,
        (
            "more members than the machines it may run on",
            "at most one member a machine",
        ),
        format!("{members} members; machines it may run on: {machines}"),
        &format!(
            "write at most {machines} members, or let it run on more machines -- place it on \
             more, or add members to its site's cluster: its members are kept apart \
             (podAntiAffinity required per machine), so one past the machines' count would \
             never start"
        ),
    ))
}

/// What a set's bound says, as its `PodDisruptionBudget` writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum Bound {
    /// The most copies that may be away.
    #[serde(rename = "maxUnavailable")]
    MaxUnavailable(u32),
    /// The fewest copies that must stay.
    #[serde(rename = "minAvailable")]
    MinAvailable(u32),
}

/// The half of a pod's template that says where its copies may run and how
/// long they wait for a lost machine -- a Deployment's, a `StatefulSet`'s,
/// a virtual machine instance's -- as the template writes it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Scheduling {
    /// The members kept apart, where they must be.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub affinity: Option<Affinity>,
    /// The spread over the machines, where it is a preference.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub topology_spread_constraints: Vec<TopologySpreadConstraint>,
    /// The taints of a lost machine tolerated for a while: none where
    /// Kubernetes' default stands.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tolerations: Vec<Toleration>,
}

impl Scheduling {
    /// The same, its pods bound besides to the nodes `node` names where the
    /// set stands on machines of its own; unchanged where `node` is none.
    #[must_use]
    pub fn bound_to(mut self, node: Option<NodeAffinity>) -> Self {
        if let Some(node) = node {
            self.affinity
                .get_or_insert_with(Affinity::default)
                .node_affinity = Some(node);
        }
        self
    }
}

/// A spread over a topology.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TopologySpreadConstraint {
    /// 1: the most two machines' counts of the set may differ by.
    pub max_skew: u32,
    /// `kubernetes.io/hostname`: each machine a domain.
    pub topology_key: &'static str,
    /// `ScheduleAnyway`: a preference, never a reason to leave a copy
    /// unscheduled.
    pub when_unsatisfiable: &'static str,
    /// The set's copies, by its name.
    pub label_selector: Selector,
}

/// Members kept apart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PodAntiAffinity {
    /// What a machine may not already run to take a member; one that comes
    /// to run it keeps what it runs.
    pub required_during_scheduling_ignored_during_execution: Vec<PodAffinityTerm>,
}

/// The pods a member keeps away from, over a topology.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PodAffinityTerm {
    /// The set's members, by its name.
    pub label_selector: Selector,
    /// `kubernetes.io/hostname`: not on the same machine.
    pub topology_key: &'static str,
}

/// A taint a copy tolerates for a while.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Toleration {
    /// One of [`NODE_LOSS_TAINTS`].
    pub key: &'static str,
    /// `Exists`: whatever its value.
    pub operator: &'static str,
    /// `NoExecute`: the effect that evicts.
    pub effect: &'static str,
    /// [`NODE_LOSS_TOLERATION`].
    pub toleration_seconds: u64,
}

/// `policy/v1` `PodDisruptionBudget`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PodDisruptionBudget {
    /// `policy/v1`.
    pub api_version: &'static str,
    /// `PodDisruptionBudget`.
    pub kind: &'static str,
    /// Its name, namespace and labels: its set's.
    pub metadata: Metadata,
    /// What it bounds.
    pub spec: BudgetSpec,
}

/// What a `PodDisruptionBudget` bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BudgetSpec {
    /// The set's copies, by its name.
    pub selector: Selector,
    /// The bound.
    #[serde(flatten)]
    pub bound: Bound,
    /// `AlwaysAllow`: a copy that is not ready may always be evicted.
    pub unhealthy_pod_eviction_policy: &'static str,
}

impl Disruption {
    /// The half of the template of the set named `selected`'s copies.
    #[must_use]
    pub fn scheduling(&self, selected: &Selected) -> Scheduling {
        let selector = || Selector {
            match_labels: selected.clone(),
        };
        let mut scheduling = Scheduling::default();
        match self.spread {
            Spread::Preferred => {
                scheduling.topology_spread_constraints = vec![TopologySpreadConstraint {
                    max_skew: 1,
                    topology_key: HOSTNAME_LABEL,
                    when_unsatisfiable: "ScheduleAnyway",
                    label_selector: selector(),
                }];
            }
            Spread::Apart => {
                scheduling.affinity = Some(Affinity {
                    node_affinity: None,
                    pod_anti_affinity: Some(PodAntiAffinity {
                        required_during_scheduling_ignored_during_execution: vec![
                            PodAffinityTerm {
                                label_selector: selector(),
                                topology_key: HOSTNAME_LABEL,
                            },
                        ],
                    }),
                });
            }
            // The volume's claim binds it to the volume's machine.
            Spread::WithItsVolume => {}
        }
        if self.tolerations == Tolerations::NodeLoss {
            scheduling.tolerations = NODE_LOSS_TAINTS
                .map(|key| Toleration {
                    key,
                    operator: "Exists",
                    effect: "NoExecute",
                    toleration_seconds: NODE_LOSS_TOLERATION,
                })
                .to_vec();
        }
        scheduling
    }

    /// The `PodDisruptionBudget` of the set whose controller `metadata`
    /// names, named, placed and labelled as it, over its copies by
    /// `selected`: none where every copy may go at once.
    #[must_use]
    pub fn budget_object(
        &self,
        metadata: Metadata,
        selected: Selected,
    ) -> Option<PodDisruptionBudget> {
        let bound = self.budget.bound()?;
        Some(PodDisruptionBudget {
            api_version: "policy/v1",
            kind: "PodDisruptionBudget",
            metadata,
            spec: BudgetSpec {
                selector: Selector {
                    match_labels: selected,
                },
                bound,
                unhealthy_pod_eviction_policy: "AlwaysAllow",
            },
        })
    }
}

// SPDX-License-Identifier: Apache-2.0

//! What k3s is given of the workloads (roadmap M5.87, part 2; research
//! `platform-services.md` §3.3, §4.1): the Kubernetes objects of each,
//! derived from its [`Workload`](crate::schema::workloads::Workload) value
//! alone. No manifest is written by hand and none passes through (Q-396):
//! what a workload's lines say is the one input, and the one function here
//! the one derivation.
//!
//! **What each workload is given:**
//!
//! - **A namespace of its own**, `<trust>-<name>` -- `workload-shop` for the
//!   project's, `plane-id` for the plane's (the trust class's word, as its
//!   identity's path says it, §12.2) -- so that no two workloads, and no
//!   workload of the project and one of the plane, ever share one (§3.3,
//!   DDS-006; roadmap M5.88). Unlabelled: every namespace is held to the
//!   restricted standard of Pod Security by the admission's default, and
//!   none may be labelled with less (decision 0148). Every object carries
//!   Kubernetes' own recommended labels alone, `app.kubernetes.io/name` and
//!   `app.kubernetes.io/managed-by`: a label of atomos's own would be
//!   built from its one namespace (decision 0319), and none is needed.
//! - **A `Deployment`** with its image as written, pinned by its digest and
//!   never pulled (`imagePullPolicy: Never`: no registry is asked, decision
//!   0148; the image reaches the node by roadmap M5.35), its copies, its
//!   memory as both request and limit -- one figure, so that a copy is
//!   never killed for memory it was promised -- and its program where the
//!   workload names one. Its pod is what the restricted standard admits and
//!   nothing more: no escalation, every capability dropped, a user that is
//!   not root, the runtime's default seccomp profile, and no token of the
//!   API server's mounted. Where the workload stands on machines of its own
//!   -- with its volume, on the machines its `machines` names, on the
//!   plane's -- its pods are bound to those nodes by their names, as k3s
//!   names a node by its machine; spread, they go where the scheduler puts
//!   them.
//! - **Its secrets** ([`projection`], roadmap M5.37): one Secret,
//!   `atomos-workload-secrets`, mounted whole at `/run/secrets` with every
//!   file `0440` under the pod's group; its variables naming a file there
//!   or holding a value of it; and the pod template's annotation of each
//!   entry's generation, so that a new generation replaces the copies.
//! - **A `HorizontalPodAutoscaler`** (decision 0431): Kubernetes' own
//!   controller, which k3s runs, holds the copies between the fewest and
//!   the most, and between them adds copies as their processor and memory
//!   use rise and gives them back as it falls ([`Scaling`]) -- by load once
//!   k3s's metrics server runs, which comes with the cluster's images
//!   (roadmap M5.9). A fixed count is the same autoscaler, its fewest its
//!   most. Its Deployment says no count of its own: the autoscaler's is the
//!   one count, and the applier, which lays the file again at every start,
//!   never sets it back -- nor, as a count it laid before and lays no more
//!   would be, to the default of one when a fixed count comes to follow
//!   the load. A copy the machines have no room for, beside what each
//!   keeps for itself (decision 0148's reservations), is never started:
//!   the scheduler places a copy only where its memory fits, and the rest
//!   wait.
//! - **A `PodDisruptionBudget`**, and in the Deployment's pods their spread
//!   and their tolerations of a lost machine (roadmap M5.12): what its set
//!   is asks, by the one derivation of [`super::disruption`] -- its copies
//!   one a machine as far as the machines allow, one away at a time in a
//!   drain, and replaced 30 s after their machine is found lost; none, and
//!   Kubernetes' own tolerations, where the workload may run on one
//!   machine alone -- the plane's, or the one server of its cluster -- whose
//!   drain is its pause.
//!
//! A workload whose image is a local one (`local_image`, Q-709) is given
//! no object until the lock list pins the digest the build took (roadmap
//! M5.35): a Deployment naming the image by its tag would not be held to
//! that image, and `unbuilt-workloads` says what waits.
//!
//! **What its entries are given:** nothing yet, each kind for the reason
//! [`PROVIDERS`] names: a database cluster is `CloudNativePG`'s (roadmap
//! M5.9), a key-value store Valkey's (M5.101), a bucket atomos's own object
//! storage's (M23), a volume a claim on the class decision 0127 names, which
//! the CSI driver provides (M19.29). A workload that mounts a volume is given
//! no object at all until its claim is built -- a pod without the claim
//! would keep its data in the container's own layer, lost at its next
//! start -- and `unbuilt-workloads` holds the project until then
//! ([`super::findings`]): never another path.
//!
//! **What other rows add** ([`Addition`]): the confinement beyond the
//! restricted standard (M5.88), the projection into the container (M5.89),
//! the ingress (M5.92), the workload's identity (M5.93) and the network
//! policies (M5.13). Each is a place of its own in the derivation that
//! emits nothing until its row builds it; the print says only what is
//! derived.
//!
//! **One writer** ([`file()`]): every object, in an order that is a function
//! of the names alone, written as one file that the image ships and
//! `atomos-node cluster-join` lays among the manifests k3s applies at every
//! start (decision 0148). Removing a workload removes its objects from the
//! file, and k3s withdraws them; no object of an entry stands in a
//! workload's lines, so a workload taken out takes no data with it (§4.1
//! item 2).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Serialize;

use super::disruption::{
    PodAntiAffinity, PodDisruptionBudget, Runtime, Scheduling, SetKind, Toleration,
    TopologySpreadConstraint,
};
use super::projection::{self, Generations, Projection};
use super::{Platform, Running, Trust};
use crate::error::Error;
use crate::schema::at;
use crate::schema::workloads::Source;

/// The longest name a workload may have: its namespace,
/// `workload-<name>`, is one DNS label of 63 characters at most.
pub const NAMESPACED_NAME: usize = 63 - "workload-".len();

/// The label k3s gives every node with its name, the machine's: what a
/// workload's pods are bound to its machines by, and spread over.
pub(super) const HOSTNAME_LABEL: &str = "kubernetes.io/hostname";

/// The kind of the controller of an interchangeable set of containers: what
/// its Deployment is and what its autoscaler scales, one fact
/// ([`super::disruption::SetKind::controller`]).
pub const DEPLOYMENT: &str = "Deployment";

/// The namespace of the workload `name` of the trust class `trust`.
#[must_use]
pub fn namespace(trust: Trust, name: &str) -> String {
    format!("{}-{name}", trust.identity_path())
}

/// An object's name, its namespace where it has one, and its labels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Metadata {
    /// Its name.
    pub name: String,
    /// Its namespace, where it is in one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Its labels, in the order written here.
    pub labels: Labels,
}

/// The labels of a workload's objects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Labels {
    /// The workload's name.
    #[serde(rename = "app.kubernetes.io/name")]
    pub name: String,
    /// atomos, [`super::admission::MANAGER`], the word its namespace is
    /// told a workload's by.
    #[serde(rename = "app.kubernetes.io/managed-by")]
    pub managed_by: &'static str,
}

/// The labels a Deployment selects its pods by: the workload's name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Selected {
    /// The workload's name.
    #[serde(rename = "app.kubernetes.io/name")]
    pub name: String,
}

/// A Kubernetes object of a workload, as k3s is given it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Object {
    /// A namespace.
    Namespace(Namespace),
    /// A Deployment.
    Deployment(Box<Deployment>),
    /// A `HorizontalPodAutoscaler`.
    HorizontalPodAutoscaler(Box<HorizontalPodAutoscaler>),
    /// A `PodDisruptionBudget`.
    PodDisruptionBudget(Box<PodDisruptionBudget>),
}

impl Object {
    /// Its kind, as Kubernetes names it.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Namespace(namespace) => namespace.kind,
            Self::Deployment(deployment) => deployment.kind,
            Self::HorizontalPodAutoscaler(autoscaler) => autoscaler.kind,
            Self::PodDisruptionBudget(budget) => budget.kind,
        }
    }

    /// Its name, and its namespace where it is in one: `workload-shop`,
    /// `workload-shop/shop`.
    #[must_use]
    pub fn named(&self) -> String {
        let metadata = match self {
            Self::Namespace(namespace) => &namespace.metadata,
            Self::Deployment(deployment) => &deployment.metadata,
            Self::HorizontalPodAutoscaler(autoscaler) => &autoscaler.metadata,
            Self::PodDisruptionBudget(budget) => &budget.metadata,
        };
        match &metadata.namespace {
            Some(namespace) => format!("{namespace}/{}", metadata.name),
            None => metadata.name.clone(),
        }
    }
}

/// `v1` `Namespace`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Namespace {
    /// `v1`.
    pub api_version: &'static str,
    /// `Namespace`.
    pub kind: &'static str,
    /// Its name and labels.
    pub metadata: Metadata,
}

/// `apps/v1` `Deployment`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Deployment {
    /// `apps/v1`.
    pub api_version: &'static str,
    /// `Deployment`.
    pub kind: &'static str,
    /// Its name, namespace and labels.
    pub metadata: Metadata,
    /// What it runs.
    pub spec: DeploymentSpec,
}

/// What a Deployment runs: no count of copies, which its autoscaler sets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentSpec {
    /// The pods it owns.
    pub selector: Selector,
    /// How its copies are replaced as its template changes -- a new
    /// generation of a secret it is given above all
    /// ([`projection::GENERATIONS`]).
    pub strategy: Strategy,
    /// Each copy.
    pub template: Template,
}

/// How a Deployment's copies are replaced: one by one, each new copy ready
/// before an old one goes -- never Kubernetes's default of a quarter at
/// once, two of eight copies, which a workload's capacity is not sized for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Strategy {
    /// `RollingUpdate`.
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// Its bounds.
    pub rolling_update: RollingUpdate,
}

impl Strategy {
    /// One by one: no copy fewer than asked, one more at the most.
    pub const ONE_BY_ONE: Self = Self {
        kind: "RollingUpdate",
        rolling_update: RollingUpdate {
            max_unavailable: 0,
            max_surge: 1,
        },
    };
}

/// The bounds of a rolling replacement, in copies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RollingUpdate {
    /// How many copies below the count asked may be missing: 0.
    pub max_unavailable: u32,
    /// How many copies above it may run meanwhile: 1.
    pub max_surge: u32,
}

/// The pods a Deployment owns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Selector {
    /// By the workload's name.
    pub match_labels: Selected,
}

/// One copy of a workload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Template {
    /// Its labels.
    pub metadata: TemplateMetadata,
    /// Its pod.
    pub spec: PodSpec,
}

/// A pod's labels, and its annotations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TemplateMetadata {
    /// The workload's labels.
    pub labels: Labels,
    /// Its annotations: the generation of each entry projected into it
    /// ([`projection::GENERATIONS`]), where it is given any.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<&'static str, String>,
}

/// A workload's pod.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PodSpec {
    /// `false`: no token of the API server's in the pod.
    pub automount_service_account_token: bool,
    /// `false`: no variables naming the namespace's Services.
    pub enable_service_links: bool,
    /// The nodes its pods may run on, where the workload stands on machines
    /// of its own, and the members kept apart, where its set is ordinal
    /// ([`super::disruption`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub affinity: Option<Affinity>,
    /// Its copies spread over the machines, where its set is
    /// interchangeable ([`super::disruption`]).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub topology_spread_constraints: Vec<TopologySpreadConstraint>,
    /// The taints of a lost machine its copies tolerate for a while, where
    /// they are replaceable ([`super::disruption`]).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tolerations: Vec<Toleration>,
    /// The pod's own.
    pub security_context: PodSecurity,
    /// The workload's one container.
    pub containers: Vec<Container>,
    /// Its volumes: its Secret, where it is given one.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<projection::Volume>,
}

/// The nodes a pod may run on, and the pods it keeps away from.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Affinity {
    /// By the nodes' own labels.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_affinity: Option<NodeAffinity>,
    /// Away from the other members of its set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pod_anti_affinity: Option<PodAntiAffinity>,
}

/// A pod bound to nodes by their labels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeAffinity {
    /// What a node must be to take a pod; one that stops being it keeps the
    /// pods it runs.
    pub required_during_scheduling_ignored_during_execution: NodeSelector,
}

/// The nodes that may take a pod.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeSelector {
    /// One term: the node's name among the machines'.
    pub node_selector_terms: Vec<NodeSelectorTerm>,
}

/// A term of a node selector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeSelectorTerm {
    /// One expression.
    pub match_expressions: Vec<Requirement>,
}

/// A node's label among values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Requirement {
    /// `kubernetes.io/hostname`.
    pub key: &'static str,
    /// `In`.
    pub operator: &'static str,
    /// The machines' names, in order.
    pub values: Vec<String>,
}

/// What the restricted standard asks of a pod.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PodSecurity {
    /// `true`.
    pub run_as_non_root: bool,
    /// The runtime's default.
    pub seccomp_profile: Seccomp,
    /// The group of the files of its volumes, which every process of the
    /// pod holds: [`projection::FS_GROUP`], where it is given its Secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fs_group: Option<u32>,
}

/// A seccomp profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Seccomp {
    /// `RuntimeDefault`.
    #[serde(rename = "type")]
    pub kind: &'static str,
}

/// `autoscaling/v2` `HorizontalPodAutoscaler`: the copies of a workload's
/// Deployment between its bounds, by their processor and memory use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HorizontalPodAutoscaler {
    /// `autoscaling/v2`.
    pub api_version: &'static str,
    /// `HorizontalPodAutoscaler`.
    pub kind: &'static str,
    /// Its name, namespace and labels: the workload's, as its Deployment's.
    pub metadata: Metadata,
    /// What it scales, within which bounds, by what.
    pub spec: AutoscalerSpec,
}

/// What an autoscaler scales, within which bounds, by what.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoscalerSpec {
    /// The workload's Deployment.
    pub scale_target_ref: ScaleTarget,
    /// The fewest copies: `minimum_replicas`.
    pub min_replicas: u32,
    /// The most copies: `maximum_replicas`.
    pub max_replicas: u32,
    /// What it scales by: processor, then memory.
    pub metrics: Vec<Metric>,
    /// How fast it adds copies and gives them back: Kubernetes'
    /// `behavior`.
    #[serde(rename = "behavior")]
    pub behaviour: Behaviour,
}

/// The object an autoscaler scales.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScaleTarget {
    /// `apps/v1`.
    pub api_version: &'static str,
    /// `Deployment`.
    pub kind: &'static str,
    /// The workload's name, its Deployment's.
    pub name: String,
}

/// A measure an autoscaler scales by: a resource of its copies' own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Metric {
    /// `Resource`.
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// Which resource, and its target.
    pub resource: ResourceMetric,
}

/// A resource of the copies and the average an autoscaler keeps it at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResourceMetric {
    /// `cpu` or `memory`.
    pub name: &'static str,
    /// The average a copy is kept at.
    pub target: Target,
}

/// The average a copy is kept at: an amount, or a share of what it asks
/// for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type")]
pub enum Target {
    /// An amount a copy uses on average, as Kubernetes writes a quantity.
    AverageValue {
        /// The amount.
        #[serde(rename = "averageValue")]
        average_value: String,
    },
    /// A percentage of what a copy asks for, on average: Kubernetes'
    /// `Utilization`.
    #[serde(rename = "Utilization")]
    Utilisation {
        /// The percentage.
        #[serde(rename = "averageUtilization")]
        average_utilisation: u32,
    },
}

/// How fast an autoscaler adds copies and gives them back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Behaviour {
    /// Adding copies.
    pub scale_up: Rules,
    /// Giving them back.
    pub scale_down: Rules,
}

/// How fast one direction goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Rules {
    /// The window whose recommendations the autoscaler weighs before it
    /// moves: the lowest of them going up, the highest going down.
    #[serde(rename = "stabilizationWindowSeconds")]
    pub stabilisation_window_seconds: u32,
    /// Of the policies' allowances, which one: `Max`, the larger.
    pub select_policy: &'static str,
    /// How many copies one period may add or give back.
    pub policies: Vec<Policy>,
}

/// How many copies one period may change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Policy {
    /// `Pods` or `Percent`.
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// How many copies, or which percentage of them.
    pub value: u32,
    /// The period, in seconds.
    pub period_seconds: u32,
}

/// How a workload's copies follow its load (decision 0431): one value for
/// every workload, whose bounds alone the project writes -- what a copy is
/// reckoned busy at, and how fast copies come and go. Each figure is
/// atomos's, the same for all, never a setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scaling {
    /// The processor time a copy is kept at on average, in thousandths of a
    /// core: a copy is reckoned one core's worth, as Cloud Run's instances
    /// are by default, and kept at six tenths of it, the target Cloud Run
    /// and App Engine both keep their instances' processor use at by
    /// default -- the room left over takes a rush while the next copy
    /// starts. An amount, not a share of a request: a copy asks for no
    /// processor time of its own, so a share would be of nothing.
    pub processor: u32,
    /// The share of its memory a copy is kept at on average, in percent: a
    /// copy's memory is its limit as well as its request, and the kernel
    /// ends a copy that reaches it, so copies are added well before;
    /// Kubernetes' tolerance of a tenth moves at 88 % and below 72 %, high
    /// enough that a runtime that holds a large steady heap is not taken
    /// for load.
    pub memory: u32,
    /// The window going up, in seconds: four of the autoscaler's rounds,
    /// fifteen seconds each (the controller manager's sync period), so
    /// that a burst shorter than a copy takes to start adds none.
    pub up_window: u32,
    /// The window going down, in seconds: Kubernetes' own five minutes,
    /// the highest recommendation of which is kept -- what stops the count
    /// from flapping as the load wavers.
    pub down_window: u32,
    /// The period of the policies going up, in seconds, in which the copies
    /// may double or grow by four, whichever is more: Kubernetes' own.
    pub up_period: u32,
    /// The copies going up by count in one period: Kubernetes' own four.
    pub up_copies: u32,
    /// The share of the copies given back in one minute at most, in
    /// percent: a half, so that a lull gives back gradually and a return
    /// of the load finds copies still running.
    pub down_share: u32,
}

/// Kubernetes' tolerance, in percent: the autoscaler changes no count
/// while a measure stays within a tenth of its target -- the controller's
/// `--horizontal-pod-autoscaler-tolerance`, 0.1 by default, which k3s
/// leaves as it is, the member's controller-manager arguments setting no
/// other. Not written in the object: `autoscaling/v2` has no field of it.
pub const TOLERANCE: u32 = 10;

/// The one [`Scaling`] of every workload.
pub const SCALING: Scaling = Scaling {
    processor: 600,
    memory: 80,
    up_window: 60,
    down_window: 300,
    up_period: 15,
    up_copies: 4,
    down_share: 50,
};

impl Scaling {
    /// The metrics it scales by: the processor first, then the memory.
    #[must_use]
    pub fn metrics(self) -> Vec<Metric> {
        vec![
            Metric {
                kind: "Resource",
                resource: ResourceMetric {
                    name: "cpu",
                    target: Target::AverageValue {
                        average_value: format!("{}m", self.processor),
                    },
                },
            },
            Metric {
                kind: "Resource",
                resource: ResourceMetric {
                    name: "memory",
                    target: Target::Utilisation {
                        average_utilisation: self.memory,
                    },
                },
            },
        ]
    }

    /// How fast copies come and go.
    #[must_use]
    pub fn behaviour(self) -> Behaviour {
        Behaviour {
            scale_up: Rules {
                stabilisation_window_seconds: self.up_window,
                select_policy: "Max",
                policies: vec![
                    Policy {
                        kind: "Percent",
                        value: 100,
                        period_seconds: self.up_period,
                    },
                    Policy {
                        kind: "Pods",
                        value: self.up_copies,
                        period_seconds: self.up_period,
                    },
                ],
            },
            scale_down: Rules {
                stabilisation_window_seconds: self.down_window,
                select_policy: "Max",
                policies: vec![Policy {
                    kind: "Percent",
                    value: self.down_share,
                    period_seconds: 60,
                }],
            },
        }
    }
}

/// The workload's container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Container {
    /// The workload's name.
    pub name: String,
    /// Its image, as written: pinned by its digest.
    pub image: String,
    /// `Never`: the image is on the node, never pulled.
    pub image_pull_policy: &'static str,
    /// Its program, where the workload names one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    /// Its variables that name or hold its secrets.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<projection::Variable>,
    /// Its memory.
    pub resources: Resources,
    /// What the restricted standard asks of a container.
    pub security_context: ContainerSecurity,
    /// Its mounts: its Secret's directory, where it is given one.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub volume_mounts: Vec<projection::VolumeMount>,
}

/// A container's memory, as request and limit alike.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Resources {
    /// What the scheduler reserves.
    pub requests: Memory,
    /// What it may not pass.
    pub limits: Memory,
}

/// An amount of memory, in bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Memory {
    /// In bytes, as Kubernetes reads a bare number.
    pub memory: String,
}

/// What the restricted standard asks of a container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerSecurity {
    /// `false`.
    pub allow_privilege_escalation: bool,
    /// Every one dropped.
    pub capabilities: Capabilities,
}

/// Capabilities dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Capabilities {
    /// `ALL`.
    pub drop: Vec<&'static str>,
}

/// What another row adds to a workload's objects: each a place of its own
/// in the derivation, that emits nothing until its row builds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Addition {
    /// The confinement beyond the restricted standard: a read-only root,
    /// memory-backed scratch, the image's own user (roadmap M5.88).
    Confinement,
    /// The projection into the container of what its references bind it
    /// to: `/bindings` (roadmap M5.89). Its secrets, `/run/secrets`, are
    /// the Deployment's own ([`projection`], roadmap M5.37).
    Projection,
    /// The ingress, its names and certificates (roadmap M5.92).
    Ingress,
    /// The workload's identity, issued per node (roadmap M5.93).
    Identity,
    /// The network policies from the firewall (roadmap M5.13).
    NetworkPolicies,
}

impl Addition {
    /// Every one, in the order the derivation adds them.
    pub const ALL: [Self; 5] = [
        Self::Confinement,
        Self::Projection,
        Self::Ingress,
        Self::Identity,
        Self::NetworkPolicies,
    ];

    /// What it adds to `workload`'s objects: nothing, until its row builds
    /// it.
    #[must_use]
    pub fn objects(self, workload: &Running<'_>) -> Vec<Object> {
        let _ = (self, workload);
        Vec::new()
    }
}

/// Who provides an entry's objects, and whether that is built: every kind
/// waits for its row (roadmap M5.9, M5.101, M23, M19.29).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Provider {
    /// The kind of entry, as the print names it.
    pub kind: &'static str,
    /// What provides it.
    pub by: &'static str,
    /// The roadmap row that builds it.
    pub row: &'static str,
}

/// The providers of the four kinds of entry, in the print's order.
pub const PROVIDERS: [Provider; 4] = [
    Provider {
        kind: "database cluster",
        by: "CloudNativePG",
        row: "M5.9",
    },
    Provider {
        kind: "key-value store",
        by: "Valkey from its maker's image",
        row: "M5.101",
    },
    Provider {
        kind: "bucket",
        by: "atomos's own object storage",
        row: "M23",
    },
    Provider {
        kind: "volume",
        by: "a claim on the storage class decision 0127 names, from atomos's CSI driver",
        row: "M19.29",
    },
];

/// The objects of `running`, derived from its value alone and from the
/// active generation of each entry it projects, `generations`: its
/// namespace, its Deployment -- its secrets projected ([`projection`]),
/// its pods spread and tolerating a lost machine as its set asks
/// ([`super::disruption`]) -- its autoscaler, and its disruption budget
/// where its set has one; none where it mounts a volume, whose claim is not
/// built (roadmap M19.29).
///
/// # Errors
///
/// [`Error::Invalid`] at the workload's name where a choice it needs --
/// its copies, its memory -- is not written: [`super::choices`] refuses
/// that before, for the project's lines; a module's are held to it here.
pub fn of(running: &Running<'_>, generations: &Generations) -> Result<Vec<Object>, Error> {
    let declaration = &running.declaration;
    let workload = declaration.declared;
    // A local image's digest is the build's to find, and its home is the
    // lock list's pin, not built yet (roadmap M5.35): until then such a
    // workload is given no object, and `unbuilt-workloads` says why -- a
    // Deployment naming an image by a tag would not be held to the image the
    // build took.
    let Some(Source::Registry(image)) = workload.source() else {
        return Ok(Vec::new());
    };
    let name = workload.name.value.clone();
    let unwritten = |field: &str| {
        super::invalid(
            declaration.file,
            at(&workload.name),
            field,
            (
                "a choice its objects need, not written",
                "the choice written, or recommended",
            ),
            format!("{name:?}"),
            "write it: a Deployment's copies and memory are the workload's to choose",
        )
    };
    let (Some(least), Some(most), Some(set)) = (
        running.copies.least(),
        running.copies.most(),
        super::disruption::derived(running),
    ) else {
        return Err(unwritten(if workload.minimum_replicas.is_none() {
            "workloads.minimum_replicas"
        } else {
            "workloads.maximum_replicas"
        }));
    };
    match set.kind {
        SetKind::Interchangeable(Runtime::Container) => {}
        // An interchangeable set of virtual machines is given its
        // instances' set (roadmap M11.4); an ordinal set, its members' (the
        // lists of one entry a member); a copy keeping its volume, its
        // objects with its volume's claim (roadmap M19.29).
        SetKind::Interchangeable(Runtime::VirtualMachine)
        | SetKind::Ordinal(_)
        | SetKind::LocalVolume(_) => return Ok(Vec::new()),
    }
    let memory = workload
        .memory
        .as_ref()
        .ok_or_else(|| unwritten("workloads.memory"))?
        .value
        .bytes()
        .to_string();
    let labels = Labels {
        name: name.clone(),
        managed_by: super::admission::MANAGER,
    };
    let namespace = namespace(declaration.trust, &name);
    let projected = Projection::of(workload);
    let selected = Selected { name: name.clone() };
    let scheduling = set
        .disruption
        .scheduling(&selected)
        .bound_to(declaration.placement.machines().map(bound));
    let metadata = Metadata {
        name: name.clone(),
        namespace: Some(namespace.clone()),
        labels: labels.clone(),
    };
    let deployment = Deployment {
        api_version: "apps/v1",
        kind: DEPLOYMENT,
        metadata: metadata.clone(),
        spec: DeploymentSpec {
            selector: Selector {
                match_labels: selected.clone(),
            },
            strategy: Strategy::ONE_BY_ONE,
            template: template(
                labels.clone(),
                &projected,
                generations,
                scheduling,
                container(workload, &image.value, memory, &projected),
            ),
        },
    };
    let mut objects = vec![
        Object::Namespace(Namespace {
            api_version: "v1",
            kind: "Namespace",
            metadata: Metadata {
                name: namespace,
                namespace: None,
                labels,
            },
        }),
        Object::Deployment(Box::new(deployment)),
        Object::HorizontalPodAutoscaler(Box::new(autoscaler(metadata.clone(), least, most))),
    ];
    objects.extend(
        set.disruption
            .budget_object(metadata, selected)
            .map(|budget| Object::PodDisruptionBudget(Box::new(budget))),
    );
    for addition in Addition::ALL {
        objects.extend(addition.objects(running));
    }
    Ok(objects)
}

/// The pod template of a workload's Deployment: its labels, the
/// generations of what it projects as its annotation ([`projection`]), and
/// its pod, scheduled as `scheduling` says.
fn template(
    labels: Labels,
    projected: &Projection,
    generations: &Generations,
    scheduling: Scheduling,
    container: Container,
) -> Template {
    Template {
        metadata: TemplateMetadata {
            labels,
            annotations: projected
                .generations(generations)
                .map(|generations| (projection::GENERATIONS, generations))
                .into_iter()
                .collect(),
        },
        spec: pod(scheduling, container, projected),
    }
}

/// The autoscaler of the Deployment `metadata` names, the autoscaler named,
/// placed and labelled as it: its copies between `least` and `most`, by
/// [`SCALING`] -- the one derivation of every workload's, and of the claim
/// that k3s's controller holds them (`k3s:workload_bounds`).
#[must_use]
pub fn autoscaler(metadata: Metadata, least: u32, most: u32) -> HorizontalPodAutoscaler {
    HorizontalPodAutoscaler {
        api_version: "autoscaling/v2",
        kind: "HorizontalPodAutoscaler",
        spec: AutoscalerSpec {
            scale_target_ref: ScaleTarget {
                api_version: "apps/v1",
                kind: DEPLOYMENT,
                name: metadata.name.clone(),
            },
            min_replicas: least,
            max_replicas: most,
            metrics: SCALING.metrics(),
            behaviour: SCALING.behaviour(),
        },
        metadata,
    }
}

/// A pod of `container` alone, placed as `scheduling` says, run as no
/// root by the runtime's default seccomp profile, given no service
/// account's token and no service's links, and the volume of its secrets
/// where `projected` gives it one.
fn pod(scheduling: Scheduling, container: Container, projected: &Projection) -> PodSpec {
    PodSpec {
        automount_service_account_token: false,
        enable_service_links: false,
        affinity: scheduling.affinity,
        topology_spread_constraints: scheduling.topology_spread_constraints,
        tolerations: scheduling.tolerations,
        security_context: PodSecurity {
            run_as_non_root: true,
            seccomp_profile: Seccomp {
                kind: "RuntimeDefault",
            },
            fs_group: projected.volume().map(|_| projection::FS_GROUP),
        },
        containers: vec![container],
        volumes: projected.volume().into_iter().collect(),
    }
}

/// `workload`'s one container, of the image `image`, its memory `memory`
/// bytes as request and limit, given what `projected` says of its secrets.
fn container(
    workload: &crate::schema::workloads::Workload,
    image: &str,
    memory: String,
    projected: &Projection,
) -> Container {
    Container {
        name: workload.name.value.clone(),
        image: image.to_owned(),
        image_pull_policy: "Never",
        command: workload
            .command
            .as_ref()
            .map(|command| command.value.words().to_vec()),
        env: projected.variables.clone(),
        resources: Resources {
            requests: Memory {
                memory: memory.clone(),
            },
            limits: Memory { memory },
        },
        security_context: ContainerSecurity {
            allow_privilege_escalation: false,
            capabilities: Capabilities { drop: vec!["ALL"] },
        },
        volume_mounts: projected.mount().into_iter().collect(),
    }
}

/// A pod bound to the nodes of `machines`, as k3s names each node by its
/// machine.
fn bound(machines: &std::collections::BTreeSet<String>) -> NodeAffinity {
    NodeAffinity {
        required_during_scheduling_ignored_during_execution: NodeSelector {
            node_selector_terms: vec![NodeSelectorTerm {
                match_expressions: vec![Requirement {
                    key: HOSTNAME_LABEL,
                    operator: "In",
                    values: machines.iter().cloned().collect(),
                }],
            }],
        },
    }
}

/// Every workload's objects of `platform`, by its trust class and then its
/// name: an order of the names alone, whatever order they are declared in;
/// each given the generations of the entries it projects, `generations`.
///
/// # Errors
///
/// As [`of`].
pub fn all(platform: &Platform<'_>, generations: &Generations) -> Result<Vec<Object>, Error> {
    let mut running: Vec<&Running<'_>> = platform.workloads.iter().collect();
    running.sort_by(|one, other| {
        (one.declaration.trust, &one.declaration.declared.name.value).cmp(&(
            other.declaration.trust,
            &other.declaration.declared.name.value,
        ))
    });
    let mut objects = Vec::new();
    for one in running {
        objects.extend(of(one, generations)?);
    }
    Ok(objects)
}

/// `objects` as the one file k3s is given: each object a document of its
/// own, in JSON, which YAML reads as it is -- nothing where there is none.
/// What wrote it is the image's header of the file, never part of the
/// derivation.
#[must_use]
pub fn file(objects: &[Object]) -> String {
    let mut text = String::new();
    for object in objects {
        // An object of strings, numbers and booleans alone: atomos-json
        // writes every one of them.
        let json = atomos_json::to_string_pretty(object).unwrap_or_default();
        let _ = writeln!(text, "---\n{json}");
    }
    text
}

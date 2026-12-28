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

use std::fmt::Write as _;

use serde::Serialize;

use super::{Platform, Running, Trust};
use crate::error::Error;
use crate::schema::at;
use crate::schema::workloads::Source;

/// The longest name a workload may have: its namespace,
/// `workload-<name>`, is one DNS label of 63 characters at most.
pub const NAMESPACED_NAME: usize = 63 - "workload-".len();

/// The label k3s gives every node with its name, the machine's: what a
/// workload's pods are bound to its machines by.
const HOSTNAME_LABEL: &str = "kubernetes.io/hostname";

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
}

impl Object {
    /// Its kind, as Kubernetes names it.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Namespace(namespace) => namespace.kind,
            Self::Deployment(deployment) => deployment.kind,
        }
    }

    /// Its name, and its namespace where it is in one: `workload-shop`,
    /// `workload-shop/shop`.
    #[must_use]
    pub fn named(&self) -> String {
        let metadata = match self {
            Self::Namespace(namespace) => &namespace.metadata,
            Self::Deployment(deployment) => &deployment.metadata,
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

/// What a Deployment runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentSpec {
    /// How many copies.
    pub replicas: u32,
    /// The pods it owns.
    pub selector: Selector,
    /// Each copy.
    pub template: Template,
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

/// A pod's labels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TemplateMetadata {
    /// The workload's labels.
    pub labels: Labels,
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
    /// of its own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub affinity: Option<Affinity>,
    /// The pod's own.
    pub security_context: PodSecurity,
    /// The workload's one container.
    pub containers: Vec<Container>,
}

/// The nodes a pod may run on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Affinity {
    /// By the nodes' own labels.
    pub node_affinity: NodeAffinity,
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
}

/// A seccomp profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Seccomp {
    /// `RuntimeDefault`.
    #[serde(rename = "type")]
    pub kind: &'static str,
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
    /// Its memory.
    pub resources: Resources,
    /// What the restricted standard asks of a container.
    pub security_context: ContainerSecurity,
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
    /// The projection into the container: `/bindings`, `/run/secrets`
    /// (roadmap M5.89).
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

/// The objects of `running`, derived from its value alone: its namespace
/// and its Deployment -- none where it mounts a volume, whose claim is not
/// built (roadmap M19.29).
///
/// # Errors
///
/// [`Error::Invalid`] at the workload's name where a choice it needs --
/// its copies, its memory -- is not written: [`super::choices`] refuses
/// that before, for the project's lines; a module's are held to it here.
pub fn of(running: &Running<'_>) -> Result<Vec<Object>, Error> {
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
    if !workload.mounts.is_empty() {
        return Ok(Vec::new());
    }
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
    let replicas = running
        .copies
        .count()
        .ok_or_else(|| unwritten("workloads.replicas"))?;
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
    let deployment = Deployment {
        api_version: "apps/v1",
        kind: "Deployment",
        metadata: Metadata {
            name: name.clone(),
            namespace: Some(namespace.clone()),
            labels: labels.clone(),
        },
        spec: DeploymentSpec {
            replicas,
            selector: Selector {
                match_labels: Selected { name: name.clone() },
            },
            template: Template {
                metadata: TemplateMetadata {
                    labels: labels.clone(),
                },
                spec: PodSpec {
                    automount_service_account_token: false,
                    enable_service_links: false,
                    affinity: declaration.placement.machines().map(bound),
                    security_context: PodSecurity {
                        run_as_non_root: true,
                        seccomp_profile: Seccomp {
                            kind: "RuntimeDefault",
                        },
                    },
                    containers: vec![container(workload, &image.value, memory)],
                },
            },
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
    ];
    for addition in Addition::ALL {
        objects.extend(addition.objects(running));
    }
    Ok(objects)
}

/// `workload`'s one container, of the image `image`, its memory `memory`
/// bytes as request and limit.
fn container(
    workload: &crate::schema::workloads::Workload,
    image: &str,
    memory: String,
) -> Container {
    Container {
        name: workload.name.value.clone(),
        image: image.to_owned(),
        image_pull_policy: "Never",
        command: workload
            .command
            .as_ref()
            .map(|command| command.value.words().to_vec()),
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
    }
}

/// A pod bound to the nodes of `machines`, as k3s names each node by its
/// machine.
fn bound(machines: &std::collections::BTreeSet<String>) -> Affinity {
    Affinity {
        node_affinity: NodeAffinity {
            required_during_scheduling_ignored_during_execution: NodeSelector {
                node_selector_terms: vec![NodeSelectorTerm {
                    match_expressions: vec![Requirement {
                        key: HOSTNAME_LABEL,
                        operator: "In",
                        values: machines.iter().cloned().collect(),
                    }],
                }],
            },
        },
    }
}

/// Every workload's objects of `platform`, by its trust class and then its
/// name: an order of the names alone, whatever order they are declared in.
///
/// # Errors
///
/// As [`of`].
pub fn all(platform: &Platform<'_>) -> Result<Vec<Object>, Error> {
    let mut running: Vec<&Running<'_>> = platform.workloads.iter().collect();
    running.sort_by(|one, other| {
        (one.declaration.trust, &one.declaration.declared.name.value).cmp(&(
            other.declaration.trust,
            &other.declaration.declared.name.value,
        ))
    });
    let mut objects = Vec::new();
    for one in running {
        objects.extend(of(one)?);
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

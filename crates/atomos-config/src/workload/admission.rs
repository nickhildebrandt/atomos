// SPDX-License-Identifier: Apache-2.0

//! What a workload's namespace admits (roadmap M5.88; research
//! `platform-services.md` §7.1, "Admission"; Q-396): no object of a kind
//! atomos writes, written by hand. Every object of a workload is to be
//! atomos's to write, from the project's lines, through one applier --
//! k3s's deploy controller, which applies the manifests `atomos-node
//! cluster-join` lays (decision 0148), the derivation of M5.87's part 2 --
//! and a `ValidatingAdmissionPolicy` of the cluster's refuses a create, an
//! update or a delete of any kind the applier writes ([`Applied`]) there
//! whose requester is not on its short list ([`REQUESTERS`]).
//!
//! **What a workload's namespace is:** one the applier made for a workload,
//! told by the label Kubernetes recommends for the tool that manages an
//! object, [`MANAGED_BY`], with atomos's word in it, [`MANAGER`] -- on the
//! namespace itself, which the derivation is to give every namespace it
//! writes, and which nobody but a requester of the list may give a
//! namespace, take from it -- also through the namespace's `status` and
//! `finalize`, which carry its labels too (decision 0148) -- or delete it
//! with. A namespace without it -- `default`, `kube-system`, an operator's
//! own, one an administrator made -- is no workload's, and the policy asks
//! nothing of it.
//!
//! **What it leaves alone, so that the cluster works as k3s is meant to**
//! (Q-550, CONTRIBUTING §15.17): every other subresource -- `status` and
//! `scale` of a controller (the way an autoscaler's count reaches a
//! Deployment, and an administrator's), `binding`, `eviction`,
//! `ephemeralcontainers`, `exec`, `log`, `portforward` -- since a rule that
//! names a resource matches none of its subresources; and every kind the
//! applier does not write, among them what controllers derive from its
//! objects (Pods, `ReplicaSets`, `EndpointSlices`, Events, Leases) and an
//! installed operator's own kinds.
//!
//! **What it does not claim:** an object of a kind the applier does not
//! write -- a Pod, a Job, a `CronJob`, a `DaemonSet`, a `ReplicaSet`, an
//! `Ingress` -- is admitted into a workload's
//! namespace from anybody Pod Security admits it from, and may mount the
//! namespace's Secrets; the policy holds the kinds atomos writes, not every
//! kind. And a requester that holds the cluster's administration may still
//! remove the policy, or ask as a requester of the list by impersonation;
//! the policy keeps a hand-written object of those kinds out on the
//! ordinary paths (`kubectl apply`, `edit`, `label`, `delete`, a workload's
//! own service account, an operator nobody named), not against the
//! cluster's own administrator who sets out to bypass it. Nor does a
//! credential of `kube-system`'s that no pod is bound to tell whether a pod
//! holds it: a pod of `kube-system` that mounts a service account's legacy
//! token, kept in a Secret of the `kubernetes.io/service-account-token`
//! type, or a token bound to a Secret asks as the controllers do -- as a
//! token the cluster's administration makes with `kubectl create token`
//! does.
//!
//! **What an administrator does instead:** an update of a workload's
//! Deployment or `StatefulSet` is refused like any other -- `kubectl
//! rollout restart`, `rollout undo`, `set image`, `set env` and `annotate`
//! each change the object itself, not a subresource -- since a change by
//! hand is one the applier never reconciles. What a workload runs is
//! changed in the project and published ([`REFUSAL`] says so); a scale, an
//! eviction, `exec`, `logs` and `debug` stay the administrator's -- a scale
//! of a workload's Deployment outside its bounds lasting until the
//! autoscaler's next round, which brings it back within them, and once the
//! autoscaler scales by load (roadmap M5.9's metrics server), any scale
//! until the count the load asks is set again -- but a scale to 0, which
//! the autoscaler stands aside from until a scale above 0, as Kubernetes
//! makes it (decision 0431).

/// The policy's name, its binding's too.
pub const POLICY: &str = "atomos-workload-objects";

/// The label that marks a namespace a workload's: Kubernetes' recommended
/// label for the tool that manages an object, which atomos's applier is to
/// give every object it writes.
pub const MANAGED_BY: &str = "app.kubernetes.io/managed-by";

/// What [`MANAGED_BY`] says on the objects atomos's applier writes.
pub const MANAGER: &str = "atomos";

/// Why a refusal of the policy refuses, after the requester and the object
/// it names, and what to do instead: the one text the policy says and its
/// claim asks for.
pub const REFUSAL: &str = "a workload's objects are written by atomos alone: change the project \
                           and publish it (roadmap M5.88, Q-396)";

/// The subresources of a namespace that carry its labels, which the policy
/// matches beside the namespace (decision 0148: each writes them).
pub const NAMESPACE_SUBRESOURCES: [&str; 2] = ["status", "finalize"];

/// What the API server adds to a requester that asks with a service
/// account's token bound to a pod: the pod's name. A credential of the
/// controller manager's carries none (measurement 0400); a pod's does.
pub const POD_BOUND: &str = "authentication.kubernetes.io/pod-name";

/// A kind of object atomos's applier writes, for the workloads and the
/// plane's services alike (research `platform-services.md` §7.1, roadmap
/// M5.87 to M5.93, M5.12): the namespace, a workload's controller, its
/// autoscaler and its disruption budget, its service, its configuration
/// and secrets, its claims, the plane's service accounts
/// and their roles, and the network policies. The one list the policy
/// matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Applied {
    /// A namespace, the workload's own (M5.87).
    Namespace,
    /// A workload's controller (M5.87).
    Deployment,
    /// A workload's controller where its copies keep an identity of their
    /// own (M5.87).
    StatefulSet,
    /// What adds a workload's copies under load and gives them back
    /// (decision 0431); its count reaches the Deployment through `scale`,
    /// a subresource the policy leaves alone.
    HorizontalPodAutoscaler,
    /// How many of a workload's copies a drain may take at once (M5.12);
    /// the disruption controller's count reaches it through `status`, a
    /// subresource the policy leaves alone.
    PodDisruptionBudget,
    /// What a workload is reached by (M5.92).
    Service,
    /// What a workload is configured by (M5.89).
    ConfigMap,
    /// What a workload is given in confidence (M5.89).
    Secret,
    /// A workload's claim on a volume (M5.87, decision 0127).
    PersistentVolumeClaim,
    /// A plane service's account (§7.1: "the service accounts the module
    /// needs").
    ServiceAccount,
    /// A plane service's rights in its namespace.
    Role,
    /// Who holds a [`Self::Role`].
    RoleBinding,
    /// What a workload's pods may reach and be reached by (M5.88, M5.13).
    NetworkPolicy,
}

impl Applied {
    /// Every kind, in the order the policy lists them.
    pub const ALL: [Self; 13] = [
        Self::Namespace,
        Self::Deployment,
        Self::StatefulSet,
        Self::HorizontalPodAutoscaler,
        Self::PodDisruptionBudget,
        Self::Service,
        Self::ConfigMap,
        Self::Secret,
        Self::PersistentVolumeClaim,
        Self::ServiceAccount,
        Self::Role,
        Self::RoleBinding,
        Self::NetworkPolicy,
    ];

    /// Its kind, as Kubernetes names it.
    #[must_use]
    pub const fn kind(self) -> &'static str {
        match self {
            Self::Namespace => "Namespace",
            Self::Deployment => "Deployment",
            Self::StatefulSet => "StatefulSet",
            Self::HorizontalPodAutoscaler => "HorizontalPodAutoscaler",
            Self::PodDisruptionBudget => "PodDisruptionBudget",
            Self::Service => "Service",
            Self::ConfigMap => "ConfigMap",
            Self::Secret => "Secret",
            Self::PersistentVolumeClaim => "PersistentVolumeClaim",
            Self::ServiceAccount => "ServiceAccount",
            Self::Role => "Role",
            Self::RoleBinding => "RoleBinding",
            Self::NetworkPolicy => "NetworkPolicy",
        }
    }

    /// Its API group: the core group's is empty.
    #[must_use]
    pub const fn group(self) -> &'static str {
        match self {
            Self::Namespace
            | Self::Service
            | Self::ConfigMap
            | Self::Secret
            | Self::PersistentVolumeClaim
            | Self::ServiceAccount => "",
            Self::Deployment | Self::StatefulSet => "apps",
            Self::HorizontalPodAutoscaler => "autoscaling",
            Self::PodDisruptionBudget => "policy",
            Self::Role | Self::RoleBinding => "rbac.authorization.k8s.io",
            Self::NetworkPolicy => "networking.k8s.io",
        }
    }

    /// Its resource, the plural an admission rule names.
    #[must_use]
    pub const fn resource(self) -> &'static str {
        match self {
            Self::Namespace => "namespaces",
            Self::Deployment => "deployments",
            Self::StatefulSet => "statefulsets",
            Self::HorizontalPodAutoscaler => "horizontalpodautoscalers",
            Self::PodDisruptionBudget => "poddisruptionbudgets",
            Self::Service => "services",
            Self::ConfigMap => "configmaps",
            Self::Secret => "secrets",
            Self::PersistentVolumeClaim => "persistentvolumeclaims",
            Self::ServiceAccount => "serviceaccounts",
            Self::Role => "roles",
            Self::RoleBinding => "rolebindings",
            Self::NetworkPolicy => "networkpolicies",
        }
    }
}

/// Who a requester of the list is, as the API server names it in
/// `request.userInfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identity {
    /// A user, by its name.
    User(&'static str),
    /// Every member of a group asking with a credential no pod is bound
    /// to: a token bound to a pod ([`POD_BOUND`]) is none of them, so that
    /// a pod of the group's namespace that is given its token the way a pod
    /// is does not ask as the group does. A legacy token kept in a Secret,
    /// or a token bound to a Secret, names no pod: a pod that mounts one
    /// asks as the group does (the module's "what it does not claim").
    Group(&'static str),
}

/// A requester the policy lets write a workload's objects, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Requester {
    /// Who.
    pub identity: Identity,
    /// Why, as the policy's file says it.
    pub because: &'static str,
}

/// The user k3s's deploy controller -- atomos's applier -- writes as: k3s's
/// supervisor, whose client certificate k3s issues to itself.
pub const APPLIER: &str = "system:k3s-supervisor";

/// The group of every service account of `kube-system`: the controller
/// manager's controllers, each of which k3s runs as an account of its own.
pub const CONTROLLERS: &str = "system:serviceaccounts:kube-system";

/// The user the scheduler asks as, k3s's certificate for it.
pub const SCHEDULER: &str = "system:kube-scheduler";

/// The requesters the policy lets write a workload's objects, and no
/// other. An operator that writes a workload's objects of its own
/// (`CloudNativePG`'s, roadmap M5.9) and a storage driver's provisioner
/// that edits claims from a pod (45-csidriver) are each added here with
/// their row, by their service account's name. CDI is not installed
/// (D-20261230-1710), so its controller is none of them: a guest's volume
/// is made by the CSI driver's clone (roadmap M19.29).
pub const REQUESTERS: [Requester; 3] = [
    Requester {
        identity: Identity::User(APPLIER),
        because: "atomos's applier, k3s's deploy controller, applying the manifests atomos-node \
                  cluster-join lays",
    },
    Requester {
        identity: Identity::Group(CONTROLLERS),
        because: "the controller manager's controllers, each as a service account of \
                  kube-system with a credential no pod holds: the namespace controller \
                  emptying a namespace the applier withdrew, the root certificate's publisher, \
                  the service account controller, the garbage collector, the volume binder and \
                  protection and the StatefulSet controller's claims",
    },
    Requester {
        identity: Identity::User(SCHEDULER),
        because: "the scheduler, which names the node a claim of a class that waits for its \
                  first consumer is to be provisioned on, an update of the claim",
    },
];

#[cfg(test)]
mod tests {
    use super::{Applied, Identity, REFUSAL, REQUESTERS};

    /// Verifies: M5.88. Technique: partition. Oracle: specification.
    /// Each kind the applier writes is named once, with the resource and
    /// the group an admission rule matches it by (§7.1's admission row),
    /// held to the Kubernetes API reference's kinds, groups and plurals.
    #[test]
    fn each_kind_the_applier_writes_is_named_by_its_group_and_resource() {
        let named: Vec<(&str, &str, &str)> = Applied::ALL
            .iter()
            .map(|applied| (applied.group(), applied.resource(), applied.kind()))
            .collect();
        assert_eq!(
            named,
            [
                ("", "namespaces", "Namespace"),
                ("apps", "deployments", "Deployment"),
                ("apps", "statefulsets", "StatefulSet"),
                (
                    "autoscaling",
                    "horizontalpodautoscalers",
                    "HorizontalPodAutoscaler"
                ),
                ("policy", "poddisruptionbudgets", "PodDisruptionBudget"),
                ("", "services", "Service"),
                ("", "configmaps", "ConfigMap"),
                ("", "secrets", "Secret"),
                ("", "persistentvolumeclaims", "PersistentVolumeClaim"),
                ("", "serviceaccounts", "ServiceAccount"),
                ("rbac.authorization.k8s.io", "roles", "Role"),
                ("rbac.authorization.k8s.io", "rolebindings", "RoleBinding"),
                ("networking.k8s.io", "networkpolicies", "NetworkPolicy"),
            ]
        );
    }

    /// Verifies: M5.88. Technique: partition. Oracle: specification.
    /// A refusal says what to do instead of the change it refuses -- change
    /// the project and publish it -- so that an administrator whose
    /// `kubectl rollout restart` or `set image` is refused is told the way
    /// that is theirs (the coordinator's ruling on the review's finding 1).
    #[test]
    fn a_refusal_says_to_change_the_project_and_publish_it() {
        assert!(
            REFUSAL.starts_with("a workload's objects are written by atomos alone: ")
                && REFUSAL.contains("change the project and publish it"),
            "{REFUSAL}"
        );
    }

    /// Verifies: M5.88. Technique: partition. Oracle: observation.
    /// The list holds the applier, the controller manager's controllers and
    /// the scheduler -- the writers the API server's audit records and the
    /// policy's partition showed in a workload's namespace (measurement
    /// 0400, runs 4 and 6) -- and nobody else: no administrator and no
    /// workload's account (Q-396).
    #[test]
    fn the_requesters_are_the_applier_the_controllers_and_the_scheduler_alone() {
        assert_eq!(
            REQUESTERS.map(|requester| requester.identity),
            [
                Identity::User("system:k3s-supervisor"),
                Identity::Group("system:serviceaccounts:kube-system"),
                Identity::User("system:kube-scheduler"),
            ]
        );
    }
}

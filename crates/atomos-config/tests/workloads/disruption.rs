// SPDX-License-Identifier: Apache-2.0

//! How a set of copies meets the loss of a machine and a drain (roadmap
//! M5.12; REQ-CLUSTER-102 to REQ-CLUSTER-105): the one derivation from what
//! a set is, how many copies it has and whether it may run on more than one
//! machine, applied to every workload's objects -- the project's and the
//! plane's alike -- and printed by `validate`.
//!
//! The oracle of every test is the table of the manual's page "Workloads and
//! the entries that keep their data" (research `stateless-ha.md` §2.1, §2.5;
//! the owner, by voice, 2026-12-20 about 02:15: tolerations of 30 s for
//! what is replaceable, `ScheduleAnyway`, an ordinal member never moved by
//! itself; about 02:35: a pause shown beforehand; the coordinator's
//! rulings of 2026-12-29: no budget on one machine alone, said once; a copy
//! keeping its volume a case of its own; an ordinal set never more members
//! than machines), stated here as expected values, never computed by the
//! code under test.

use std::fmt::Write as _;
use std::num::NonZeroU32;
use std::path::Path;

use atomos_config::error::{Error, Location};
use atomos_config::project::Project;
use atomos_config::workload::disruption::{
    self, Budget, Derived, Eligible, Runtime, SetKind, Spread, Tolerations,
};
use atomos_config::workload::objects::{self, Labels, Metadata, Selected};
use atomos_config::workload::shown;
use atomos_config::workload::{Cluster, Constructed, Context, Declared, Machine, Platform};
use proptest::prelude::*;

use super::objects::NONE;
use super::{IMAGE, line_of, project_of_machines, taken_as_valid};

/// Every kind of set.
const KINDS: [SetKind; 6] = [
    SetKind::Interchangeable(Runtime::Container),
    SetKind::Interchangeable(Runtime::VirtualMachine),
    SetKind::Ordinal(Runtime::Container),
    SetKind::Ordinal(Runtime::VirtualMachine),
    SetKind::LocalVolume(Runtime::Container),
    SetKind::LocalVolume(Runtime::VirtualMachine),
];

/// Both answers to where a set may run.
const ELIGIBLE: [Eligible; 2] = [Eligible::One, Eligible::Several];

/// `copies`, which is never none.
fn copies(copies: u32) -> NonZeroU32 {
    NonZeroU32::new(copies).expect("a set has a copy")
}

/// The set `name`'s template half and its budget, as JSON -- `null` where
/// it has no budget -- for a set of `kind` with `count` copies that may run
/// where `eligible` says.
fn rendered(
    kind: SetKind,
    count: u32,
    eligible: Eligible,
    name: &str,
) -> (atomos_json::Value, atomos_json::Value) {
    let derived = disruption::of(kind, copies(count), eligible);
    let selected = Selected {
        name: name.to_owned(),
    };
    let half = atomos_json::to_value(derived.scheduling(&selected)).expect("JSON");
    let budget = derived.budget_object(
        Metadata {
            name: name.to_owned(),
            namespace: Some(format!("workload-{name}")),
            labels: Labels {
                name: name.to_owned(),
                managed_by: "atomos",
            },
        },
        selected,
    );
    (half, atomos_json::to_value(&budget).expect("JSON"))
}

/// The selector of the set `name`, as the table writes it.
fn selector(name: &str) -> atomos_json::Value {
    atomos_json::json!({ "matchLabels": { "app.kubernetes.io/name": name } })
}

/// The table's spread of an interchangeable set `name`.
fn preferred(name: &str) -> atomos_json::Value {
    atomos_json::json!([{
        "maxSkew": 1,
        "topologyKey": "kubernetes.io/hostname",
        "whenUnsatisfiable": "ScheduleAnyway",
        "labelSelector": selector(name),
    }])
}

/// The table's members of an ordinal set `name` kept apart.
fn apart(name: &str) -> atomos_json::Value {
    atomos_json::json!({
        "requiredDuringSchedulingIgnoredDuringExecution": [{
            "labelSelector": selector(name),
            "topologyKey": "kubernetes.io/hostname",
        }],
    })
}

/// The table's tolerations of a replaceable set.
fn thirty_seconds() -> atomos_json::Value {
    atomos_json::json!([
        {
            "key": "node.kubernetes.io/not-ready",
            "operator": "Exists",
            "effect": "NoExecute",
            "tolerationSeconds": 30,
        },
        {
            "key": "node.kubernetes.io/unreachable",
            "operator": "Exists",
            "effect": "NoExecute",
            "tolerationSeconds": 30,
        },
    ])
}

/// The table's budget of the project's set `name`, bounded by `bound`.
fn budget(name: &str, bound: (&str, u32)) -> atomos_json::Value {
    let mut spec = atomos_json::json!({
        "selector": selector(name),
        "unhealthyPodEvictionPolicy": "AlwaysAllow",
    });
    if let Some(spec) = spec.as_object_mut() {
        spec.insert(bound.0.to_owned(), atomos_json::json!(bound.1));
    }
    atomos_json::json!({
        "apiVersion": "policy/v1",
        "kind": "PodDisruptionBudget",
        "metadata": {
            "name": name,
            "namespace": format!("workload-{name}"),
            "labels": {
                "app.kubernetes.io/name": name,
                "app.kubernetes.io/managed-by": "atomos",
            },
        },
        "spec": spec,
    })
}

/// Verifies: M5.12, REQ-CLUSTER-102, REQ-CLUSTER-103, REQ-CLUSTER-104. Technique: decision-table, combinatorial, boundary. Oracle: specification.
///
/// Every kind of set, by one, two, three and seven copies, on one machine
/// and on several -- the set of one the boundary. The documented table
/// (stateless-ha §2.1; the owner, 2026-12-20 about 02:15): an
/// interchangeable set spread with `maxSkew: 1` and `ScheduleAnyway`, and
/// on several machines tolerating a lost one 30 s; an ordinal set kept
/// apart by required anti-affinity with Kubernetes' default tolerations,
/// none written; a copy keeping its volume given neither, its volume's
/// claim binding it; on several machines a container set's budget
/// `maxUnavailable: 1`, a virtual machines' an integer `minAvailable` of its
/// copies less one -- `0` for a set of one, which a drain then never waits
/// on for ever -- one eviction at a time either way; on one machine no
/// budget, as its drain is its pause, and Kubernetes' default tolerations,
/// as it could start nowhere else.
#[test]
fn every_kind_of_set_is_spread_budgeted_and_tolerant_as_the_table_says() {
    for kind in KINDS {
        for eligible in ELIGIBLE {
            for count in [1, 2, 3, 7] {
                let (half, object) = rendered(kind, count, eligible, "shop");
                let expected_half = match (kind, eligible) {
                    (SetKind::Interchangeable(_), Eligible::Several) => atomos_json::json!({
                        "topologySpreadConstraints": preferred("shop"),
                        "tolerations": thirty_seconds(),
                    }),
                    (SetKind::Interchangeable(_), Eligible::One) => atomos_json::json!({
                        "topologySpreadConstraints": preferred("shop"),
                    }),
                    (SetKind::Ordinal(_), _) => atomos_json::json!({
                        "affinity": { "podAntiAffinity": apart("shop") },
                    }),
                    (SetKind::LocalVolume(_), _) => atomos_json::json!({}),
                };
                assert_eq!(half, expected_half, "{kind:?} of {count} on {eligible:?}");
                let (expected_budget, most) = match (eligible, kind.runtime()) {
                    (Eligible::One, _) => (atomos_json::Value::Null, None),
                    (Eligible::Several, Runtime::Container) => {
                        (budget("shop", ("maxUnavailable", 1)), Some(1))
                    }
                    (Eligible::Several, Runtime::VirtualMachine) => {
                        (budget("shop", ("minAvailable", count - 1)), Some(1))
                    }
                };
                assert_eq!(
                    object, expected_budget,
                    "{kind:?} of {count} on {eligible:?}"
                );
                assert_eq!(
                    disruption::of(kind, copies(count), eligible)
                        .budget
                        .max_unavailable(),
                    most,
                    "{kind:?} of {count} on {eligible:?}"
                );
            }
        }
    }
}

/// Verifies: M5.12. Technique: partition. Oracle: specification.
///
/// stateless-ha §2.1's table: each kind of set is held by its controller --
/// a Deployment, a `VirtualMachineInstanceReplicaSet`, a `StatefulSet`, a
/// `VirtualMachine` for each ordinal member -- and is printed so; a copy
/// keeping its volume (§2.3, §2.4) is printed as itself, with no
/// controller promised (the coordinator's ruling of 2026-12-29: roadmap
/// M19.29 chooses it).
#[test]
fn each_kind_of_set_is_held_by_its_controller() {
    assert_eq!(
        KINDS.map(SetKind::controller),
        [
            Some("Deployment"),
            Some("VirtualMachineInstanceReplicaSet"),
            Some("StatefulSet"),
            Some("VirtualMachine"),
            None,
            None,
        ]
    );
    assert_eq!(
        KINDS.map(|kind| kind.to_string()),
        [
            "interchangeable containers, a Deployment",
            "interchangeable virtual machines, a VirtualMachineInstanceReplicaSet",
            "ordinal containers, a StatefulSet",
            "ordinal virtual machines, a VirtualMachine for each member",
            "one container keeping its volume on its machine",
            "one virtual machine keeping its volume on its machine",
        ]
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: M5.12, REQ-CLUSTER-102, REQ-CLUSTER-104. Technique: property. Oracle: invariant.
    ///
    /// Over every kind, any count of copies and either answer to where it
    /// may run, the owner's words of 2026-12-20 about 02:15 hold: an
    /// interchangeable set on several machines tolerates exactly the two
    /// taints of a lost machine, `NoExecute`, for 30 s; every interchangeable
    /// set is spread with `maxSkew: 1` and `ScheduleAnyway` (E5:
    /// `DoNotSchedule` deadlocks); every ordinal set has no toleration
    /// written and its members required apart; a copy keeping its volume
    /// neither spread nor kept apart in its pod; and a set on one machine
    /// alone tolerates nothing for a while and has no budget.
    #[test]
    fn what_is_replaceable_waits_thirty_seconds_and_an_ordinal_member_is_never_moved(
        kind in prop::sample::select(KINDS.to_vec()),
        eligible in prop::sample::select(ELIGIBLE.to_vec()),
        count in 1_u32..10_000,
    ) {
        let derived = disruption::of(kind, copies(count), eligible);
        let scheduling = derived.scheduling(&Selected { name: "set".to_owned() });
        let tolerated: Vec<(&str, &str, &str, u64)> = scheduling
            .tolerations
            .iter()
            .map(|toleration| {
                (
                    toleration.key,
                    toleration.operator,
                    toleration.effect,
                    toleration.toleration_seconds,
                )
            })
            .collect();
        if let (SetKind::Interchangeable(_), Eligible::Several) = (kind, eligible) {
            prop_assert_eq!(derived.tolerations, Tolerations::NodeLoss);
            prop_assert_eq!(
                tolerated,
                vec![
                    ("node.kubernetes.io/not-ready", "Exists", "NoExecute", 30),
                    ("node.kubernetes.io/unreachable", "Exists", "NoExecute", 30),
                ]
            );
        } else {
            prop_assert_eq!(derived.tolerations, Tolerations::KubernetesDefault);
            prop_assert!(tolerated.is_empty());
        }
        if let SetKind::Interchangeable(_) = kind {
            prop_assert_eq!(derived.spread, Spread::Preferred);
            prop_assert_eq!(scheduling.topology_spread_constraints.len(), 1);
            prop_assert_eq!(
                scheduling.topology_spread_constraints[0].when_unsatisfiable,
                "ScheduleAnyway"
            );
            prop_assert_eq!(scheduling.topology_spread_constraints[0].max_skew, 1);
            prop_assert!(scheduling.affinity.is_none());
        } else if let SetKind::LocalVolume(_) = kind {
            prop_assert_eq!(derived.spread, Spread::WithItsVolume);
            prop_assert!(scheduling.topology_spread_constraints.is_empty());
            prop_assert!(scheduling.affinity.is_none());
        } else {
            prop_assert_eq!(derived.spread, Spread::Apart);
            prop_assert!(scheduling.topology_spread_constraints.is_empty());
            let required = scheduling
                .affinity
                .and_then(|affinity| affinity.pod_anti_affinity)
                .map(|anti| anti.required_during_scheduling_ignored_during_execution);
            prop_assert_eq!(
                required.map(|terms| terms[0].topology_key),
                Some("kubernetes.io/hostname")
            );
        }
        prop_assert_eq!(derived.budget == Budget::Unbounded, eligible == Eligible::One);
    }

    /// Verifies: M5.12, REQ-CLUSTER-103. Technique: property. Oracle: invariant.
    ///
    /// `kubevirt-sources` §8 through stateless-ha §2.1, over any count of
    /// copies on several machines: a virtual machines' budget is always an
    /// integer `minAvailable`, its copies less one, never a percentage nor
    /// `maxUnavailable`, which a VMI without `/scale` admits nothing by; a
    /// container set's always `maxUnavailable: 1`; and either admits one
    /// eviction at a time, never none (a drain that could never end) and
    /// never two.
    #[test]
    fn a_budget_admits_one_eviction_at_a_time_and_a_virtual_machine_s_is_an_integer(
        ordinal in any::<bool>(),
        count in 1_u32..10_000,
    ) {
        let (vms, containers) = if ordinal {
            (SetKind::Ordinal(Runtime::VirtualMachine), SetKind::Ordinal(Runtime::Container))
        } else {
            (
                SetKind::Interchangeable(Runtime::VirtualMachine),
                SetKind::Interchangeable(Runtime::Container),
            )
        };
        let (_, vm_budget) = rendered(vms, count, Eligible::Several, "set");
        prop_assert_eq!(
            vm_budget.pointer("/spec/minAvailable"),
            Some(&atomos_json::json!(count - 1))
        );
        prop_assert_eq!(vm_budget.pointer("/spec/maxUnavailable"), None);
        let (_, container_budget) = rendered(containers, count, Eligible::Several, "set");
        prop_assert_eq!(
            container_budget.pointer("/spec/maxUnavailable"),
            Some(&atomos_json::json!(1))
        );
        prop_assert_eq!(container_budget.pointer("/spec/minAvailable"), None);
        for kind in [vms, containers] {
            prop_assert_eq!(
                disruption::of(kind, copies(count), Eligible::Several)
                    .budget
                    .max_unavailable(),
                Some(1)
            );
        }
    }
}

/// The project of three machines with the workload `shop` of three copies.
fn three_copies() -> Project {
    taken_as_valid(&project_of_machines(
        3,
        &format!(
            "workloads:\n  - name: shop\n    image: {IMAGE}\n    minimum_replicas: 3\n    \
             maximum_replicas: 3\n    memory: 512MiB\n"
        ),
    ))
}

/// `project` checked as the project's check builds it, in the cluster of
/// the site `hq` of `members` members.
fn in_a_cluster(project: &Project, members: usize) -> Platform<'_> {
    let mut context = Context::of(project, &[]);
    context.cluster = Some(Cluster {
        site: Machine {
            name: "hq",
            at: Location { line: 1, column: 1 },
        },
        members,
    });
    Platform::of(
        &context,
        &[Declared::by_the_project(
            project,
            atomos_config::project::FILE,
        )],
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The documents of `platform`'s workload `name`: its objects as JSON.
fn documents_of(platform: &Platform<'_>, name: &str) -> Vec<atomos_json::Value> {
    let running = platform
        .workload(name)
        .unwrap_or_else(|| panic!("no workload {name}"));
    objects::of(running, &NONE)
        .expect("derived")
        .iter()
        .map(|object| atomos_json::to_value(object).expect("JSON"))
        .collect()
}

/// The kinds of `objects`, in order.
fn kinds(objects: &[atomos_json::Value]) -> Vec<&str> {
    objects
        .iter()
        .filter_map(|object| object.pointer("/kind").and_then(atomos_json::Value::as_str))
        .collect()
}

/// Verifies: M5.12, REQ-CLUSTER-102, REQ-CLUSTER-103, REQ-CLUSTER-104. Technique: scenario. Oracle: specification.
///
/// The documented table: a container workload spread over a cluster of
/// three carries in its Deployment's pods the spread and the tolerations of
/// an interchangeable set, and beside it stands its `PodDisruptionBudget`
/// of `maxUnavailable: 1` over the same pods, named, placed and labelled as
/// the Deployment.
#[test]
fn a_container_workload_s_objects_carry_the_set_s_spread_tolerations_and_budget() {
    let project = three_copies();
    let platform = in_a_cluster(&project, 3);
    let derived = documents_of(&platform, "shop");
    assert_eq!(
        kinds(&derived),
        [
            "Namespace",
            "Deployment",
            "HorizontalPodAutoscaler",
            "PodDisruptionBudget"
        ]
    );
    let pod = derived[1].pointer("/spec/template/spec").expect("a pod");
    assert_eq!(
        pod.pointer("/topologySpreadConstraints"),
        Some(&preferred("shop"))
    );
    assert_eq!(pod.pointer("/tolerations"), Some(&thirty_seconds()));
    // Spread by the scheduler: no node affinity, and no anti-affinity.
    assert_eq!(pod.pointer("/affinity"), None);
    assert_eq!(derived[3], budget("shop", ("maxUnavailable", 1)));
    // The autoscaler scales the very controller the objects hold, the one
    // the set's kind names.
    assert_eq!(
        derived[1]
            .pointer("/kind")
            .and_then(atomos_json::Value::as_str),
        SetKind::Interchangeable(Runtime::Container).controller()
    );
    assert_eq!(objects::DEPLOYMENT, "Deployment");
    assert_eq!(
        derived[2].pointer("/spec/scaleTargetRef"),
        Some(&atomos_json::json!({
            "apiVersion": derived[1].pointer("/apiVersion"),
            "kind": derived[1].pointer("/kind"),
            "name": derived[1].pointer("/metadata/name"),
        }))
    );
    // The budget selects the Deployment's own pods.
    assert_eq!(
        derived[1].pointer("/spec/selector"),
        derived[3].pointer("/spec/selector")
    );
}

/// Verifies: M5.12, REQ-CLUSTER-102, REQ-CLUSTER-103. Technique: metamorphic, boundary. Oracle: relation.
///
/// Q-580 (one server, or three and more): the same workload in a cluster
/// of one member and of three. The spread is the same -- over one machine it
/// is met as it stands -- but a drain of the one member would wait for ever
/// on a budget, as no replacement could start elsewhere: there it is given
/// none, and Kubernetes' own tolerations; the rest of its objects is the
/// same.
#[test]
fn a_cluster_of_one_member_spreads_the_same_and_holds_no_drain() {
    let project = three_copies();
    let one = documents_of(&in_a_cluster(&project, 1), "shop");
    let three = documents_of(&in_a_cluster(&project, 3), "shop");
    assert_eq!(kinds(&three).len(), 4);
    assert_eq!(
        kinds(&one),
        ["Namespace", "Deployment", "HorizontalPodAutoscaler"]
    );
    let mut without = three[1].clone();
    if let Some(pod) = without
        .pointer_mut("/spec/template/spec")
        .and_then(atomos_json::Value::as_object_mut)
    {
        pod.remove("tolerations");
    }
    assert_eq!(one[1], without);
    assert!(
        one[1]
            .pointer("/spec/template/spec/topologySpreadConstraints")
            .is_some()
    );
    assert_eq!(one[0], three[0]);
    assert_eq!(one[2], three[2]);
}

/// The plane's workload `directory` of two copies, built by a module, and
/// a project of two machines whose plane is `beta`.
fn plane_service() -> (Project, Constructed) {
    let read = taken_as_valid(&project_of_machines(
        2,
        &format!(
            "workloads:\n  - name: directory\n    image: {IMAGE}\n    minimum_replicas: 2\n    \
             maximum_replicas: 2\n    memory: 256MiB\n"
        ),
    ));
    let plane = taken_as_valid(&format!("{}plane: beta\n", project_of_machines(2, "")));
    let constructed = Constructed {
        workloads: read.workloads,
        ..Constructed::default()
    };
    (plane, constructed)
}

/// The checked model of the plane `plane`'s `constructed` workloads.
fn of_the_plane<'a>(plane: &'a Project, constructed: &'a Constructed) -> Platform<'a> {
    Platform::of(
        &Context::of(plane, &[]),
        &[Declared::by_the_plane(constructed, "the identity module")],
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Verifies: M5.12, REQ-CLUSTER-105. Technique: partition. Oracle: specification.
///
/// Q-361 (no replication settings for atomos's own services): a service of
/// the plane is given its spread, its tolerations and its budget by what
/// its set is and where it may run, as a project's workload is, with no
/// field to write them by -- bound to the plane's one machine, it is
/// spread as the table says, has no budget that would hold a drain of that
/// machine, and keeps Kubernetes' own tolerations, as it could start
/// nowhere else.
#[test]
fn a_plane_service_is_given_the_same_derivation_by_its_kind() {
    let (plane, constructed) = plane_service();
    let platform = of_the_plane(&plane, &constructed);
    let derived = documents_of(&platform, "directory");
    assert_eq!(
        kinds(&derived),
        ["Namespace", "Deployment", "HorizontalPodAutoscaler"]
    );
    let pod = derived[1].pointer("/spec/template/spec").expect("a pod");
    assert_eq!(
        pod.pointer("/topologySpreadConstraints"),
        Some(&preferred("directory"))
    );
    assert_eq!(pod.pointer("/tolerations"), None);
    assert_eq!(
        pod.pointer(
            "/affinity/nodeAffinity/requiredDuringSchedulingIgnoredDuringExecution/\
             nodeSelectorTerms/0/matchExpressions/0/values"
        ),
        Some(&atomos_json::json!(["beta"]))
    );
    let running = platform
        .workload("directory")
        .expect("the plane's workload");
    let set = disruption::derived(running).expect("its set");
    assert_eq!(set.said()[2], ("with its machine", ONE_MACHINE.to_owned()));
    assert_eq!(set.said().len(), 3);
}

/// What `validate` says, once, of a set that may run on one machine alone
/// (the coordinator's ruling of 2026-12-29).
const ONE_MACHINE: &str = "it stops with its one machine, in a drain or a loss, and starts again \
                           when the machine returns, which a drain's plan shows beforehand (no \
                           PodDisruptionBudget; Kubernetes' default tolerations)";

/// What `validate` says of `project`'s workload `name`'s set, aspect by
/// aspect, each with the line it follows from.
fn set_said(project: &Project, name: &str) -> Vec<(String, String, Option<u64>)> {
    let shown = shown::of(project, atomos_config::project::FILE, &[]).expect("shown");
    shown
        .said
        .iter()
        .filter(|said| {
            said.subject == format!("workload {name}")
                && [
                    "set",
                    "spread",
                    "disruption budget",
                    "machine lost",
                    "with its machine",
                ]
                .contains(&said.aspect.as_str())
        })
        .map(|said| {
            (
                said.aspect.clone(),
                said.said.clone(),
                said.from.map(|from| from.line),
            )
        })
        .collect()
}

/// The lines `validate` prints of a set, `aspects` saying `said`, each at
/// `line`.
fn printed(line: u64, aspects: &[&str], said: &[&str]) -> Vec<(String, String, Option<u64>)> {
    aspects
        .iter()
        .zip(said)
        .map(|(aspect, said)| ((*aspect).to_owned(), (*said).to_owned(), Some(line)))
        .collect()
}

/// The four aspects `validate` prints of a set on several machines.
const SEVERAL: [&str; 4] = ["set", "spread", "disruption budget", "machine lost"];

/// The three aspects `validate` prints of a set on one machine alone.
const ONE: [&str; 3] = ["set", "spread", "with its machine"];

/// Verifies: M5.12, REQ-CLUSTER-103, REQ-CLUSTER-104. Technique: partition. Oracle: specification.
///
/// Decision 0100 (a consequence is printed with its line, never written),
/// over the sets a project writes -- interchangeable of three,
/// interchangeable of one, a copy that keeps its volume on one machine, and
/// one whose volume stands on two: an interchangeable set is replaced 30 s
/// after its machine is found lost; a set of one pauses while it is started
/// again elsewhere (the owner, 2026-12-20 about 02:35); a copy keeping its
/// volume is printed as itself, with no controller promised, waits for its
/// machine and starts again where its volume is; and one confined to its
/// one machine is said once to stop with it, with no budget (the
/// coordinator's rulings of 2026-12-29) -- each printed at the line that
/// makes it so: the fewest copies, or the volume's mount.
#[test]
fn validate_prints_what_each_set_is_and_how_it_meets_a_loss_and_a_drain() {
    let source = project_of_machines(
        2,
        &format!(
            "volumes:\n  - name: notes-data\n    machines: [alpha]\n    backed_up: false\n  - \
             name: index-data\n    machines: [alpha, beta]\n    backed_up: false\nworkloads:\n  \
             - name: shop\n    image: {IMAGE}\n    minimum_replicas: 3\n    maximum_replicas: \
             6\n    memory: 512MiB\n  - name: clock\n    image: {IMAGE}\n    minimum_replicas: \
             1\n    maximum_replicas: 1\n    memory: 64MiB\n  - name: notes\n    image: \
             {IMAGE}\n    memory: 64MiB\n    mounts:\n      - {{ volume: notes-data, path: \
             /data }}\n  - name: index\n    image: {IMAGE}\n    memory: 64MiB\n    mounts:\n      \
             - {{ volume: index-data, path: /data }}\n"
        ),
    );
    let project = taken_as_valid(&source);
    let preferred = "one copy a machine as far as the machines allow, and never left unscheduled \
                     for want of one (topologySpreadConstraints over kubernetes.io/hostname, \
                     maxSkew 1, ScheduleAnyway)";
    let with_its_volume = "where its volume is, its one copy with it (the volume's own node \
                           affinity; nothing written in the pod)";
    let replaced = "its copies there are started elsewhere 30 s after the machine is found lost, \
                    about 85 s after the loss (not-ready and unreachable tolerated 30 s)";
    let waits = "its one copy waits for its machine, where its volume is: a restore elsewhere is \
                 a deliberate step (Kubernetes' default tolerations)";
    let drained = "one copy away at a time in a drain, the next once its replacement is ready \
                   (PodDisruptionBudget maxUnavailable 1)";
    let started_again = format!(
        "{drained}; while it runs one copy, a drain stops it until it is started on another \
         machine, which the plan shows beforehand"
    );
    let where_its_volume_is = format!(
        "{drained}; a drain of its machine stops it until it starts again where its volume is, \
         which the plan shows beforehand"
    );
    let keeping = |volume: &str| {
        format!(
            "one container keeping its volume on its machine: the volume {volume}; no other copy \
             stands in for it, and its objects wait for the volume's claim (roadmap M19.29)"
        )
    };
    let interchangeable = "interchangeable containers, a Deployment: any copy stands in for \
                           another";
    assert_eq!(
        set_said(&project, "shop"),
        printed(
            line_of(&source, "minimum_replicas: 3"),
            &SEVERAL,
            &[interchangeable, preferred, drained, replaced]
        )
    );
    assert_eq!(
        set_said(&project, "clock"),
        printed(
            line_of(&source, "minimum_replicas: 1"),
            &SEVERAL,
            &[interchangeable, preferred, &started_again, replaced]
        )
    );
    assert_eq!(
        set_said(&project, "notes"),
        printed(
            line_of(&source, "volume: notes-data, path"),
            &ONE,
            &[&keeping("notes-data"), with_its_volume, ONE_MACHINE]
        )
    );
    assert_eq!(
        set_said(&project, "index"),
        printed(
            line_of(&source, "volume: index-data, path"),
            &SEVERAL,
            &[
                &keeping("index-data"),
                with_its_volume,
                &where_its_volume_is,
                waits
            ]
        )
    );
}

/// Verifies: M5.12, REQ-CLUSTER-103. Technique: scenario, boundary. Oracle: specification.
///
/// Q-580 (one server, or three and more), from the project's own lines: the
/// site's cluster carries how many members it has, and a workload spread
/// over a cluster of three is given its budget, while the same over a
/// cluster of one is said once to stop with its one machine and has none.
#[test]
fn a_site_s_cluster_carries_its_members_and_one_member_holds_no_drain() {
    let of_members = |members: &str| {
        taken_as_valid(&project_of_machines(
            3,
            &format!(
                "sites:\n  - name: hq\n    timezone: UTC\n    people: 10\n    cluster:\n      \
                 machines: [{members}]\nworkloads:\n  - name: shop\n    image: {IMAGE}\n    \
                 minimum_replicas: 3\n    maximum_replicas: 3\n    memory: 512MiB\n"
            ),
        ))
    };
    let three = of_members("alpha, beta, gamma");
    let one = of_members("alpha");
    let context = Context::of(&three, &[]);
    assert_eq!(
        context
            .cluster
            .as_ref()
            .map(|cluster| (cluster.site.name, cluster.members)),
        Some(("hq", 3))
    );
    assert_eq!(
        Context::of(&one, &[])
            .cluster
            .map(|cluster| cluster.members),
        Some(1)
    );
    let aspects = |project: &Project| -> Vec<String> {
        set_said(project, "shop")
            .into_iter()
            .map(|(aspect, _, _)| aspect)
            .collect()
    };
    assert_eq!(aspects(&three), SEVERAL);
    assert_eq!(aspects(&one), ONE);
    assert_eq!(set_said(&one, "shop")[2].1, ONE_MACHINE);
}

/// An ordinal set of containers of `members` members, written at line 7.
fn ordinal(members: u32) -> Derived {
    let kind = SetKind::Ordinal(Runtime::Container);
    Derived {
        kind,
        from: Location { line: 7, column: 5 },
        field: "workloads.members",
        fewest: copies(members),
        eligible: Eligible::Several,
        volume: None,
        disruption: disruption::of(kind, copies(members), Eligible::Several),
    }
}

/// Verifies: M5.12, REQ-CLUSTER-104. Technique: partition. Oracle: specification.
///
/// F3 (D-20261226-1644) through the brief's words: an ordinal set on several
/// machines is printed as its members kept apart, one away at a time in a
/// drain, and "an ordinal member is not moved by itself" when its machine is
/// lost -- the same four aspects as every set on several machines -- and
/// never as copies that stand in for one another.
#[test]
fn an_ordinal_set_is_printed_kept_apart_and_never_moved_by_itself() {
    let said = ordinal(3).said();
    assert_eq!(
        said,
        [
            (
                "set",
                "ordinal containers, a StatefulSet: each member carries a fact of its own, and \
                 none stands in for another"
                    .to_owned()
            ),
            (
                "spread",
                "never two members on one machine (podAntiAffinity required over \
                 kubernetes.io/hostname)"
                    .to_owned()
            ),
            (
                "disruption budget",
                "one copy away at a time in a drain, the next once its replacement is ready \
                 (PodDisruptionBudget maxUnavailable 1)"
                    .to_owned()
            ),
            (
                "machine lost",
                "an ordinal member is not moved by itself: it returns with its machine, or after \
                 `atomos machine out-of-service` (roadmap M5.118) (Kubernetes' default \
                 tolerations)"
                    .to_owned()
            ),
        ]
    );
}

/// Verifies: M5.12, REQ-CLUSTER-102. Technique: boundary, decision-table. Oracle: specification.
///
/// The coordinator's ruling of 2026-12-29: members kept apart by a required
/// anti-affinity past the machines' count would never start, so `validate`
/// refuses an ordinal set with more members than the machines it may run
/// on -- at the line it follows from, naming both numbers and the two ways
/// out -- and takes one of as many members as machines or fewer, any other
/// kind of set over any machines, and a set where no cluster is known.
#[test]
fn an_ordinal_set_of_more_members_than_machines_is_refused() {
    let fits = |set: &Derived, machines: usize| {
        disruption::fits(set, machines, atomos_config::project::FILE)
    };
    let Err(Error::Invalid(refused)) = fits(&ordinal(3), 2) else {
        panic!("three members on two machines taken");
    };
    assert_eq!(refused.location, Location { line: 7, column: 5 });
    assert_eq!(refused.field, "workloads.members");
    assert_eq!(
        refused.problem,
        "more members than the machines it may run on"
    );
    assert_eq!(refused.found, "3 members; machines it may run on: 2");
    for way_out in [
        "write at most 2 members",
        "add members to its site's cluster",
    ] {
        assert!(refused.remedy.contains(way_out), "{}", refused.remedy);
    }
    assert!(matches!(fits(&ordinal(2), 1), Err(Error::Invalid(_))));
    for (set, machines) in [
        (ordinal(2), 2),
        (ordinal(1), 1),
        (ordinal(3), 7),
        (ordinal(5), 0),
    ] {
        assert!(
            fits(&set, machines).is_ok(),
            "{} members on {machines}",
            set.fewest
        );
    }
    for kind in [
        SetKind::Interchangeable(Runtime::Container),
        SetKind::Interchangeable(Runtime::VirtualMachine),
        SetKind::LocalVolume(Runtime::Container),
    ] {
        let set = Derived { kind, ..ordinal(3) };
        assert!(fits(&set, 1).is_ok(), "{kind:?}");
    }
}

/// Verifies: M5.12. Technique: partition. Oracle: specification.
///
/// Decision 0100: what follows from a choice not written is not derived --
/// a workload whose copies are not written has no set, and the choices say
/// what to write.
#[test]
fn a_workload_whose_copies_are_not_written_is_given_no_set() {
    let (plane, mut constructed) = plane_service();
    constructed.workloads[0].minimum_replicas = None;
    constructed.workloads[0].maximum_replicas = None;
    let platform = of_the_plane(&plane, &constructed);
    let running = platform
        .workload("directory")
        .expect("the plane's workload");
    assert_eq!(disruption::derived(running), None);
}

/// Verifies: M5.12, REQ-CLUSTER-102, REQ-CLUSTER-103, REQ-CLUSTER-104. Technique: partition. Oracle: specification.
///
/// The golden copy, reviewed against the documented table when it was
/// blessed (`ATOMOS_BLESS=1`): a container workload of three copies in a
/// cluster of three as k3s is given it; the template's half and the budget
/// of a set of two ordinal members -- containers and virtual machines -- and
/// of two interchangeable virtual machines, as their objects write them;
/// and a plane service of two on the plane's one machine.
#[test]
fn the_rendered_sets_are_the_golden_copy() {
    let mut text = String::new();
    let project = three_copies();
    let platform = in_a_cluster(&project, 3);
    text.push_str("# a container workload of three copies, in a cluster of three\n");
    text.push_str(&objects::file(
        &objects::all(&platform, &NONE).expect("derived"),
    ));
    for kind in [
        SetKind::Ordinal(Runtime::Container),
        SetKind::Ordinal(Runtime::VirtualMachine),
        SetKind::Interchangeable(Runtime::VirtualMachine),
    ] {
        let (half, budget) = rendered(kind, 2, Eligible::Several, "members");
        writeln!(
            text,
            "# {kind}, two on several machines: its template's half, then its budget\n---\n{}\n\
             ---\n{}",
            atomos_json::to_string_pretty(&half).expect("JSON"),
            atomos_json::to_string_pretty(&budget).expect("JSON"),
        )
        .expect("written to a string");
    }
    let (plane, constructed) = plane_service();
    text.push_str("# a plane service of two, on the plane's one machine\n");
    text.push_str(&objects::file(
        &objects::all(&of_the_plane(&plane, &constructed), &NONE).expect("derived"),
    ));
    atomos_testkit::golden::held(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/workloads/disruption.txt"),
        text,
    );
}

/// Verifies: M5.12. Technique: partition. Oracle: specification.
///
/// One number for the planner (roadmap M16.2, M16.9), as Kubernetes'
/// Eviction API admits an eviction while the copies that stay meet the
/// bound: one of a container set by `maxUnavailable: 1`; one of a virtual
/// machines' set of any count by `minAvailable` its copies less one; and no
/// bound where the set may run on one machine alone -- each said as
/// `validate` says it.
#[test]
fn the_budget_is_one_number_the_planner_reads() {
    assert_eq!(Budget::OneUnavailable.max_unavailable(), Some(1));
    assert_eq!(Budget::Unbounded.max_unavailable(), None);
    for count in [1, 2, 3, 7] {
        let budget = Budget::AllButOne {
            copies: copies(count),
        };
        assert_eq!(budget.max_unavailable(), Some(1));
        assert_eq!(
            budget.to_string(),
            format!(
                "one copy away at a time in a drain, the next once its replacement is ready \
                 (PodDisruptionBudget minAvailable {})",
                count - 1
            )
        );
    }
}

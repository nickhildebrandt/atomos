// SPDX-License-Identifier: Apache-2.0

//! Where data lives (research `platform-services.md` §4.3, "the rule for
//! placement"; decision 0127): written where it is a choice, a consequence
//! elsewhere, one word `machines`, a set in no order.

use atomos_config::workload::placement::Placement;
use atomos_config::workload::{Context, Declared, Platform};

use super::{
    IMAGE, MACHINES, contradiction_of, line_of, platform, project_of_machines, read_source,
    refusal_of_project, taken_as_valid,
};

/// A kind of entry that stands on machines, and how one is written.
#[derive(Debug, Clone, Copy)]
enum PlacedKind {
    /// A database cluster: on one machine or more.
    Cluster,
    /// A key-value store that does not evict: on exactly one.
    Store,
    /// A volume: on one machine or more.
    Volume,
}

impl PlacedKind {
    const ALL: [Self; 3] = [Self::Cluster, Self::Store, Self::Volume];

    /// The block and its entry `data`, `placed` its line of `machines` or
    /// nothing.
    fn entry(self, placed: &str) -> String {
        match self {
            Self::Cluster => format!(
                "database_clusters:\n  - name: data-db\n{placed}    memory: 1GiB\n    \
                 databases:\n      - name: data\n"
            ),
            Self::Store => format!(
                "key_value_stores:\n  - name: data\n{placed}    memory: 64MiB\n    evicting: \
                 false\n"
            ),
            Self::Volume => format!("volumes:\n  - name: data\n{placed}"),
        }
    }

    /// The field its placement is refused at.
    fn field(self) -> &'static str {
        match self {
            Self::Cluster => "database_clusters.machines",
            Self::Store => "key_value_stores.machines",
            Self::Volume => "volumes.machines",
        }
    }

    /// Whether it may stand on more than one machine.
    fn several(self) -> bool {
        !matches!(self, Self::Store)
    }
}

/// `machines` written as a line of an entry.
fn machines(names: &[&str]) -> String {
    format!("    machines: [{}]\n", names.join(", "))
}

/// The placement `kind`'s entry of `source` takes.
fn placement_of(kind: PlacedKind, source: &str) -> Placement {
    let project = taken_as_valid(source);
    let platform = platform(&project);
    match kind {
        PlacedKind::Cluster => platform.database_clusters[0].placement.clone(),
        PlacedKind::Store => platform.key_value_stores[0].placement.clone(),
        PlacedKind::Volume => platform.volumes[0].placement.clone(),
    }
}

/// Technique: combinatorial testing, every count of machines that may hold
/// data (1, 2, 3) against every kind of entry that stands on machines, and
/// each way of writing its placement: not written, one machine, all of
/// them. Oracle: §4.3's rule -- a choice with several machines, a
/// consequence with one; a store that does not evict on exactly one
/// (its append-only file on one pool).
#[test]
fn placement_is_written_where_it_is_a_choice_over_every_count_and_kind() {
    for count in 1..=3 {
        let holders = &MACHINES[..count];
        for kind in PlacedKind::ALL {
            let label = format!("{kind:?} on {count} machine(s)");
            // Not written.
            let source = project_of_machines(count, &kind.entry(""));
            match (count, placement_of(kind, &source)) {
                (1, Placement::Alone { machines, at }) => {
                    assert_eq!(
                        machines.into_iter().collect::<Vec<_>>(),
                        ["alpha"],
                        "{label}"
                    );
                    assert_eq!(at.line, line_of(&source, "- name: alpha"), "{label}");
                }
                (2.., Placement::Unwritten) => {}
                (_, other) => panic!("{label}, not written: {other:?}"),
            }
            // One machine written.
            let source = project_of_machines(count, &kind.entry(&machines(&["alpha"])));
            if count == 1 {
                let invalid = refusal_of_project(&source);
                assert_eq!(invalid.field, kind.field(), "{label}");
                assert!(
                    invalid.problem.starts_with("a consequence written"),
                    "{label}: {}",
                    invalid.problem
                );
            } else {
                assert!(
                    matches!(placement_of(kind, &source), Placement::Written { machines, .. }
                        if machines.len() == 1),
                    "{label}"
                );
            }
            // Every machine written.
            let source = project_of_machines(count, &kind.entry(&machines(holders)));
            match (count, kind.several()) {
                (1, _) => assert_eq!(refusal_of_project(&source).field, kind.field(), "{label}"),
                (_, true) => match placement_of(kind, &source) {
                    Placement::Written { machines, at } => {
                        assert_eq!(machines.len(), count, "{label}");
                        assert_eq!(at.line, line_of(&source, "machines: ["), "{label}");
                    }
                    other => panic!("{label}: {other:?}"),
                },
                (_, false) => {
                    let invalid = refusal_of_project(&source);
                    assert_eq!(invalid.field, kind.field(), "{label}");
                    assert_eq!(invalid.expected, "exactly one machine", "{label}");
                }
            }
        }
    }
}

/// Technique: equivalence partitioning of a written placement's invalid
/// classes. Oracle: §4.3 -- a placement names machines that hold data,
/// each once, one at least; a class's machines and a name no machine has
/// hold none.
#[test]
fn a_placement_names_machines_that_hold_data_each_once() {
    for kind in PlacedKind::ALL {
        for (written, why) in [
            (machines(&[]), "empty"),
            (machines(&["alpha", "alpha"]), "twice"),
            (machines(&["kiosk"]), "a class"),
            (machines(&["delta"]), "no machine"),
        ] {
            let source = project_of_machines(3, &kind.entry(&written));
            let error = read_source(&source).expect_err(why);
            assert_eq!(error.field(), kind.field(), "{kind:?}, {why}");
        }
    }
}

/// Technique: boundary -- no machine that may hold data. Oracle: rules.md,
/// "Single machine or class": a class's machines have no identity to place
/// data on, so an entry of a project of classes alone is refused at its
/// name.
#[test]
fn an_entry_no_machine_may_hold_is_refused_at_its_name() {
    let source = project_of_machines(0, &PlacedKind::Volume.entry(""));
    let invalid = refusal_of_project(&source);
    assert_eq!(invalid.field, "volumes.machines");
    assert_eq!(invalid.location.line, line_of(&source, "- name: data"));
}

/// Technique: equivalence partitioning of the stores. Oracle: §4.3 -- a
/// store that evicts keeps nothing: spread by the scheduler, never placed
/// nor backed up by a line, and such a line is refused against `evicting`.
#[test]
fn a_store_that_evicts_is_spread_and_takes_no_placement() {
    let store = "key_value_stores:\n  - name: cache\n    memory: 64MiB\n    evicting: true\n";
    let source = project_of_machines(2, store);
    let project = taken_as_valid(&source);
    assert_eq!(
        platform(&project).key_value_stores[0].placement,
        Placement::Spread
    );
    for (line, field) in [
        ("    machines: [alpha]\n", "key_value_stores.machines"),
        ("    backed_up: false\n", "key_value_stores.backed_up"),
    ] {
        let source = super::project_of_machines(2, &format!("{store}{line}"));
        let contradiction = contradiction_of(&source);
        assert_eq!(contradiction.primary.field, field);
        assert_eq!(
            contradiction.related[0].location.line,
            line_of(&source, "evicting: true")
        );
    }
}

/// Technique: decision table over a workload's local entries. Oracle:
/// §4.3 -- a workload's volumes and stores that do not evict stand on one
/// placement (its state is one snapshot of one pool), refused naming each
/// line where they stand apart; a store that evicts and a database cluster
/// are not local and may stand anywhere.
#[test]
fn a_workload_s_local_entries_share_one_placement() {
    let entries = "volumes:
  - name: files
    machines: [alpha]
key_value_stores:
  - name: queue
    memory: 64MiB
    evicting: false
    machines: [beta]
  - name: cache
    memory: 64MiB
    evicting: true
";
    let workload = |stores: &str| {
        format!(
            "workloads:
  - name: app
    image: {IMAGE}
    memory: 256MiB
    key_value_stores: [{stores}]
    mounts:
      - volume: files
        path: /srv/files
"
        )
    };
    // Apart: the volume on alpha, the queue on beta.
    let source = project_of_machines(3, &format!("{entries}{}", workload("queue")));
    let contradiction = contradiction_of(&source);
    assert_eq!(contradiction.primary.field, "workloads.key_value_stores");
    assert_eq!(
        contradiction.primary.location.line,
        line_of(&source, "key_value_stores: [queue]")
    );
    let lines: Vec<u64> = contradiction
        .related
        .iter()
        .map(|anchor| anchor.location.line)
        .collect();
    assert!(
        lines.contains(&line_of(&source, "- volume: files")),
        "{lines:?}"
    );
    assert!(
        lines.contains(&line_of(&source, "machines: [alpha]")),
        "{lines:?}"
    );
    assert!(
        lines.contains(&line_of(&source, "machines: [beta]")),
        "{lines:?}"
    );

    // Together: the queue moved to alpha, the cache evicting anywhere.
    let together = source.replace("machines: [beta]", "machines: [alpha]");
    let together = together.replace(
        "key_value_stores: [queue]",
        "key_value_stores: [queue, cache]",
    );
    let project = taken_as_valid(&together);
    let platform = platform(&project);
    match &platform.workloads[0].declaration.placement {
        Placement::With {
            entry, machines, ..
        } => {
            assert_eq!(entry, "files");
            assert_eq!(machines.iter().collect::<Vec<_>>(), ["alpha"]);
        }
        other => panic!("{other:?}"),
    }
}

/// Technique: equivalence partitioning. Oracle: §4.3 -- a workload that
/// keeps nothing on a machine of its own is spread by the scheduler.
#[test]
fn a_workload_without_local_entries_is_spread() {
    let source = project_of_machines(
        2,
        &format!(
            "workloads:\n  - name: web\n    image: {IMAGE}\n    minimum_replicas: 2\n    maximum_replicas: 2\n    memory: 64MiB\n"
        ),
    );
    let project = taken_as_valid(&source);
    assert_eq!(
        platform(&project).workloads[0].declaration.placement,
        Placement::Spread
    );
}

/// Technique: equivalence partitioning of `instances` and pairs. Oracle:
/// rules.md "Single machine or class" and the router pair's role -- a
/// class's machines and a pair's members hold no workload's data, so a
/// project of one single machine beside them places its data there as a
/// consequence.
#[test]
fn only_single_machines_hold_data() {
    let source = project_of_machines(1, &PlacedKind::Volume.entry("")).replace(
        "  - name: kiosk\n",
        "  - name: gw\n    instances: pair\n  - name: kiosk\n",
    );
    assert_eq!(
        taken_as_valid(&source).machines.len(),
        4,
        "the pair read as two members"
    );
    match placement_of(PlacedKind::Volume, &source) {
        Placement::Alone { machines, .. } => {
            assert_eq!(machines.into_iter().collect::<Vec<_>>(), ["alpha"]);
        }
        other => panic!("{other:?}"),
    }
}

/// Technique: equivalence partitioning. Oracle: research
/// `platform-services.md` §4.2 -- a workload whose store stands on one
/// machine reaches it over the network and runs its copies spread; only a
/// volume it mounts pins it.
#[test]
fn a_workload_that_uses_a_store_alone_is_spread() {
    let source = project_of_machines(
        3,
        &format!(
            "key_value_stores:\n  - name: jobs\n    memory: 64MiB\n    evicting: false\n    \
             machines: [gamma]\nworkloads:\n  - name: app\n    image: {IMAGE}\n    memory: \
             64MiB\n    minimum_replicas: 2\n    maximum_replicas: 2\n    key_value_stores: [jobs]\n"
        ),
    );
    let project = taken_as_valid(&source);
    assert_eq!(
        platform(&project).workloads[0].declaration.placement,
        Placement::Spread
    );
}

/// Technique: boundary value analysis of `machines`, the empty set and a
/// set written where no machine may hold data. Oracle: D1 -- a list
/// written empty is refused at its line, in the file as every field written
/// with nothing is, and in a declaration built in code by the constructor
/// itself; and "single machine or class" -- a placement written in a
/// project of classes alone is refused at the line that writes it.
#[test]
fn a_placement_written_empty_or_with_no_holder_is_refused_at_its_line() {
    for kind in PlacedKind::ALL {
        let empty = project_of_machines(2, &kind.entry(&machines(&[])));
        let invalid = refusal_of_project(&empty);
        assert_eq!(invalid.field, kind.field(), "{kind:?}");
        assert_eq!(invalid.location.line, line_of(&empty, "machines: []"));

        let classes = project_of_machines(0, &kind.entry(&machines(&["kiosk"])));
        let invalid = refusal_of_project(&classes);
        assert_eq!(invalid.field, kind.field(), "{kind:?}");
        assert_eq!(
            invalid.location.line,
            line_of(&classes, "machines: [kiosk]")
        );

        let mut built = taken_as_valid(&project_of_machines(2, &kind.entry(&machines(&["alpha"]))));
        let placed = match kind {
            PlacedKind::Cluster => built.database_clusters[0].machines.as_mut(),
            PlacedKind::Store => built.key_value_stores[0].machines.as_mut(),
            PlacedKind::Volume => built.volumes[0].machines.as_mut(),
        };
        placed.expect("written").value.clear();
        let error = Platform::of(
            &Context::of(&built, &[]),
            &[Declared::by_the_project(
                &built,
                atomos_config::project::FILE,
            )],
        )
        .expect_err("an empty placement built in code");
        assert_eq!(error.field(), kind.field(), "{kind:?}");
        assert!(
            atomos_error::said(&error).contains("an empty placement"),
            "{}",
            atomos_error::said(&error)
        );
    }
}

/// Technique: equivalence partitioning of a placement's print, the one
/// holder and a choice not yet written. Oracle: §4.3 and decision 0100 --
/// with one machine to hold data the placement is a consequence, printed
/// as that machine; a choice not written (refused by the choices, printed
/// before they are) says so.
#[test]
fn a_placement_prints_as_what_it_is() {
    let alone = placement_of(
        PlacedKind::Volume,
        &project_of_machines(1, &PlacedKind::Volume.entry("")),
    );
    assert_eq!(
        alone.to_string(),
        "on alpha, the one machine that holds workloads' data"
    );
    let unwritten = placement_of(
        PlacedKind::Volume,
        &project_of_machines(2, &PlacedKind::Volume.entry("")),
    );
    assert_eq!(unwritten, Placement::Unwritten);
    assert_eq!(unwritten.to_string(), "not written");
}

/// The machine files of [`MACHINES`]' first `count`: the first provides the
/// network `lan`, a router; the others are on it.
fn routed_files(count: usize) -> Vec<(String, atomos_config::project::ImageFile)> {
    MACHINES
        .iter()
        .take(count)
        .enumerate()
        .map(|(index, name)| {
            let text = if index == 0 {
                "networks:\n  - network: lan\n    role: provider\n"
            } else {
                "networks:\n  - network: lan\n"
            };
            let path = format!("{name}.atomos.yaml");
            let file = atomos_config::project::image(&path, text)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            (path, file)
        })
        .collect()
}

/// Technique: equivalence partitioning of the machines, a router and the
/// others, with their files read and without. Oracle: F11, a hard rule --
/// a router never depends on the cluster, so a machine whose file provides
/// a network holds no workload's data: it is never recommended, named it is
/// refused, and with one other machine the placement is a consequence on
/// that one. Unread, its file says nothing, and the project's file alone
/// cannot tell.
#[test]
fn a_machine_that_provides_a_network_holds_no_data() {
    use atomos_config::choices::Missing;
    use atomos_config::workload::choices::gathered;

    let unwritten = project_of_machines(3, &PlacedKind::Cluster.entry(""));
    let project = taken_as_valid(&unwritten);
    let files = routed_files(3);
    let read = read_of(&project, &files);
    let mut missing: Vec<Missing> = Vec::new();
    gathered(&project, atomos_config::project::FILE, &read, &mut missing)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let placed = missing
        .iter()
        .find(|missing| missing.field == "database_clusters.machines")
        .expect("asked");
    assert_eq!(placed.recommended.as_deref(), Some("beta, gamma"));

    // Named, the router is refused at its line.
    let on_router = taken_as_valid(&project_of_machines(
        3,
        &PlacedKind::Cluster.entry(&machines(&["alpha", "beta"])),
    ));
    let error = Platform::of(
        &Context::of(&on_router, &read_of(&on_router, &files)),
        &[Declared::by_the_project(
            &on_router,
            atomos_config::project::FILE,
        )],
    )
    .expect_err("a cluster on the router");
    assert_eq!(error.field(), "database_clusters.machines");
    assert!(
        atomos_error::said(&error).contains("provides a network"),
        "{}",
        atomos_error::said(&error)
    );

    // A router and one other machine: the other holds it, a consequence.
    let two = taken_as_valid(&project_of_machines(2, &PlacedKind::Cluster.entry("")));
    let files = routed_files(2);
    let platform = Platform::of(
        &Context::of(&two, &read_of(&two, &files)),
        &[Declared::by_the_project(&two, atomos_config::project::FILE)],
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        platform.database_clusters[0].placement.machines().cloned(),
        Some(std::collections::BTreeSet::from(["beta".to_owned()]))
    );
}

/// `files` borrowed as [`Context::of`] takes them, each beside its machine's
/// entry of `project`.
fn read_of<'p>(
    project: &'p atomos_config::project::Project,
    files: &'p [(String, atomos_config::project::ImageFile)],
) -> Vec<(
    &'p atomos_config::project::Entry,
    &'p str,
    &'p atomos_config::project::ImageFile,
)> {
    project
        .machines
        .iter()
        .zip(files)
        .map(|(entry, (path, file))| (entry, path.as_str(), file))
        .collect()
}

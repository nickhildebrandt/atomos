// SPDX-License-Identifier: Apache-2.0

//! Properties of the core, over inputs nobody thought of (§7: proptest
//! beside the examples).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use atomos_config::workload::placement::Placement;
use atomos_config::workload::{Context, Declared, Platform};
use proptest::prelude::*;

use super::{IMAGE, read_source};

/// The names a project of [`placed_on`] gives its cluster, its database,
/// its volume and its workload, in that order.
type EntryNames = [String; 4];

/// A project of the machines `machines`, in that order, whose cluster
/// stands on `cluster`, whose volume on `volume`, and a workload that
/// mounts the volume and refers to the cluster's database -- each named as
/// `named` says.
fn placed_on(
    machines: &[String],
    cluster: &[String],
    volume: &[String],
    named: &EntryNames,
) -> String {
    let [cluster_name, database, volume_name, workload] = named;
    let mut text = String::from(
        "name: office\ndomain: office.example.com\nnetworks:\n  - name: lan\n    range: \
         192.168.10.0/24\nmachines:\n",
    );
    for machine in machines {
        write!(text, "  - name: {machine}\n    instances: one\n").expect("written to a string");
    }
    write!(
        text,
        "database_clusters:
  - name: {cluster_name}
    machines: [{}]
    memory: 1GiB
    databases:
      - name: {database}
volumes:
  - name: {volume_name}
    machines: [{}]
workloads:
  - name: {workload}
    image: {IMAGE}
    memory: 256MiB
    database: {database}
    migrations: {{ at_start: true }}
    mounts:
      - volume: {volume_name}
        path: /srv/files
",
        cluster.join(", "),
        volume.join(", ")
    )
    .expect("written to a string");
    text
}

/// What the model says of a project of [`placed_on`], machines and entries
/// by name: the cluster's, the volume's and the workload's machines; the
/// workload's copies; and the names the model derives from -- the cluster,
/// the database the workload refers to, the volume it mounts and follows,
/// and the workload.
fn said_of(source: &str) -> Result<Vec<BTreeSet<String>>, String> {
    let project = read_source(source).map_err(|error| atomos_error::said(&error))?;
    let platform = Platform::of(
        &Context::of(&project, &[]),
        &[Declared::by_the_project(
            &project,
            atomos_config::project::FILE,
        )],
    )
    .map_err(|error| atomos_error::said(&error))?;
    let machines = |placement: &Placement| placement.machines().cloned().unwrap_or_default();
    let running = &platform.workloads[0];
    let workload = running.declaration.declared;
    let followed = match &running.declaration.placement {
        Placement::With { entry, .. } => entry.clone(),
        other => format!("{other:?}"),
    };
    let one = |name: &str| BTreeSet::from([name.to_owned()]);
    Ok(vec![
        machines(&platform.database_clusters[0].placement),
        machines(&platform.volumes[0].placement),
        machines(&running.declaration.placement),
        one(&format!(
            "{}..{}",
            running.copies.least().unwrap_or(0),
            running.copies.most().unwrap_or(0)
        )),
        one(&platform.database_clusters[0].declared.name.value),
        one(&workload
            .database
            .as_ref()
            .map_or_else(String::new, |name| name.value.clone())),
        one(&followed),
        one(&workload.name.value),
    ])
}

/// Four names of the grammar for the entries and the workload, apart from
/// each other, from the machines' and from every reserved name.
fn four_names() -> impl Strategy<Value = EntryNames> {
    prop::collection::btree_set("e[a-z]{2,8}", 4).prop_map(|names| {
        let names: Vec<String> = names.into_iter().collect();
        [
            names[0].clone(),
            names[1].clone(),
            names[2].clone(),
            names[3].clone(),
        ]
    })
}

/// Three machine names of the grammar, apart from each other and from the
/// project's other names.
fn three_names() -> impl Strategy<Value = Vec<String>> {
    prop::collection::btree_set("m[a-z]{2,8}", 3).prop_map(|names| names.into_iter().collect())
}

/// Whether two of `names` are equal.
fn has_twins(names: &[&str]) -> bool {
    let mut seen = BTreeSet::new();
    names.iter().any(|name| !seen.insert(*name))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Technique: metamorphic testing -- the machines renamed and listed in
    /// another order, each placement's set written in another order, and
    /// every entry and the workload renamed. Oracle: §4.3's set in no order
    /// and §4.1's reference by name -- what the model says changes in the
    /// names alone, as the renaming maps them, and never in what stands
    /// where nor in how many copies run.
    #[test]
    fn renaming_or_reordering_changes_nothing_but_names(
        names in three_names(),
        order in Just(vec![0_usize, 1, 2]).prop_shuffle(),
        cluster_count in 1_usize..=3,
        volume_count in 1_usize..=3,
        volume_from in 0_usize..3,
        renamed_entries in four_names(),
    ) {
        let first = ["alpha", "beta", "gamma"].map(str::to_owned);
        let entries = ["shop-db", "shop", "files", "app"].map(str::to_owned);
        let cluster: Vec<String> = first[..cluster_count].to_vec();
        let volume: Vec<String> = (0..volume_count)
            .map(|offset| first[(volume_from + offset) % 3].clone())
            .collect();
        let original = said_of(&placed_on(&first, &cluster, &volume, &entries)).expect("taken");

        let rename: BTreeMap<&str, &str> = first
            .iter()
            .chain(&entries)
            .map(String::as_str)
            .zip(names.iter().chain(&renamed_entries).map(String::as_str))
            .collect();
        let renamed = |list: &[String]| -> Vec<String> {
            let mut out: Vec<String> = list.iter().map(|name| rename[name.as_str()].to_owned()).collect();
            out.reverse();
            out
        };
        let machines: Vec<String> = order.iter().map(|index| names[*index].clone()).collect();
        let changed = said_of(&placed_on(
            &machines,
            &renamed(&cluster),
            &renamed(&volume),
            &renamed_entries,
        ))
        .expect("taken");

        let mapped: Vec<BTreeSet<String>> = original
            .iter()
            .enumerate()
            .map(|(index, set)| {
                if index == 3 {
                    set.clone()
                } else {
                    set.iter().map(|name| rename[name.as_str()].to_owned()).collect()
                }
            })
            .collect();
        prop_assert_eq!(changed, mapped);
    }

    /// Technique: property-based, random names for every entry and random
    /// references to them. Oracle: §4.1 and §4.3 -- a project the rules
    /// take has every name that keeps data once, and each reference
    /// resolves to exactly one entry of its kind; one they refuse has a
    /// reference that resolves to none, or a name twice.
    #[test]
    fn each_reference_resolves_to_exactly_one_entry_or_is_refused(
        stores in prop::collection::vec("[ab]{3}", 0..3),
        buckets in prop::collection::vec("[ab]{3}", 0..3),
        volumes in prop::collection::vec("[ab]{3}", 0..3),
        referred in (
            prop::collection::btree_set("[ab]{3}", 0..3),
            prop::collection::btree_set("[ab]{3}", 0..3),
            prop::collection::btree_set("[ab]{3}", 0..3),
        ),
    ) {
        let (to_stores, to_buckets, to_volumes) = referred;
        let mut text = String::from(
            "name: office\ndomain: office.example.com\nnetworks:\n  - name: lan\n    range: \
             192.168.10.0/24\nmachines:\n  - name: alpha\n    instances: one\n",
        );
        let block = |text: &mut String, key: &str, names: &[String], extra: &str| {
            if !names.is_empty() {
                writeln!(text, "{key}:").expect("written to a string");
                for name in names {
                    write!(text, "  - name: {name}\n{extra}").expect("written to a string");
                }
            }
        };
        block(&mut text, "key_value_stores", &stores, "    memory: 64MiB\n    evicting: true\n");
        block(&mut text, "buckets", &buckets, "");
        block(&mut text, "volumes", &volumes, "");
        write!(text, "workloads:\n  - name: app\n    image: {IMAGE}\n    memory: 64MiB\n").expect("written to a string");
        let listed = |set: &BTreeSet<String>| set.iter().cloned().collect::<Vec<_>>().join(", ");
        if !to_stores.is_empty() {
            writeln!(text, "    key_value_stores: [{}]", listed(&to_stores)).expect("written to a string");
        }
        if !to_buckets.is_empty() {
            writeln!(text, "    buckets: [{}]", listed(&to_buckets)).expect("written to a string");
        }
        if !to_volumes.is_empty() {
            text.push_str("    mounts:\n");
            for volume in &to_volumes {
                write!(text, "      - volume: {volume}\n        path: /srv/{volume}\n").expect("written to a string");
            }
        }
        let all: Vec<&str> = stores
            .iter()
            .chain(&buckets)
            .chain(&volumes)
            .map(String::as_str)
            .collect();
        let resolves = |names: &BTreeSet<String>, of: &[String]| {
            names.iter().all(|name| of.iter().filter(|entry| *entry == name).count() == 1)
        };
        let valid = !has_twins(&all)
            && resolves(&to_stores, &stores)
            && resolves(&to_buckets, &buckets)
            && resolves(&to_volumes, &volumes);
        let taken = read_source(&text);
        prop_assert_eq!(taken.is_ok(), valid, "{}\n{:?}", text, taken.err().map(|error| atomos_error::said(&error)));
    }

    /// Technique: property-based. Oracle: §4.3's one namespace -- whatever
    /// names the entries that keep data are given, a project the rules take
    /// has no two of them equal.
    #[test]
    fn no_two_names_of_the_shared_namespace_are_equal_in_a_project_taken(
        names in prop::collection::vec("[ab]{3}", 4),
    ) {
        let text = format!(
            "name: office\ndomain: office.example.com\nmachines:\n  - name: alpha\n    \
             instances: one\ndatabase_clusters:\n  - name: db\n    memory: 1GiB\n    databases:\n      \
             - name: {}\nkey_value_stores:\n  - name: {}\n    memory: 64MiB\n    evicting: true\n\
             buckets:\n  - name: {}\nvolumes:\n  - name: {}\n",
            names[0], names[1], names[2], names[3]
        );
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        prop_assert_eq!(read_source(&text).is_ok(), !has_twins(&names));
    }
}

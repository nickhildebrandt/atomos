// SPDX-License-Identifier: Apache-2.0

//! One name, one thing (research `platform-services.md` §4.3): the entries
//! that keep data share one namespace, every entry is named once, a bucket's
//! name is S3's, and a workload takes no name the project or the platform
//! uses.

use atomos_config::schema::buckets::{Affix, S3_RESERVED, SHORTEST};
use atomos_config::workload::names::{RESERVED, reserved};

use super::{
    IMAGE, last_line_of, project_of_machines, read_source, refusal_of_project, taken_as_valid,
};

/// One entry of each kind that keeps data, each named as `names` says, in
/// the order database, store, bucket, volume.
fn one_of_each(names: [&str; 4]) -> String {
    let [database, store, bucket, volume] = names;
    format!(
        "database_clusters:
  - name: main-db
    memory: 1GiB
    databases:
      - name: {database}
key_value_stores:
  - name: {store}
    memory: 64MiB
    evicting: true
buckets:
  - name: {bucket}
volumes:
  - name: {volume}
"
    )
}

/// Technique: pairwise testing over the four kinds that keep data, each
/// pair given one name. Oracle: §4.3 -- databases, stores, buckets and
/// volumes are one namespace, so a reference by bare name means one thing;
/// the second is refused at its line.
#[test]
fn the_entries_that_keep_data_share_one_namespace() {
    let distinct = ["alpha-data", "bravo-data", "charlie-data", "delta-data"];
    taken_as_valid(&project_of_machines(1, &one_of_each(distinct)));
    for first in 0..4 {
        for second in first + 1..4 {
            let mut names = distinct;
            names[second] = names[first];
            let source = project_of_machines(1, &one_of_each(names));
            let error = read_source(&source).expect_err("one name twice");
            let said = atomos_error::said(&error);
            assert!(said.contains(names[first]), "{first}, {second}: {said}");
        }
    }
}

/// Technique: equivalence partitioning of each block's own names. Oracle:
/// §4.3 -- every entry is named once: two clusters, two workloads, two
/// volumes of one name are refused.
#[test]
fn every_entry_is_named_once() {
    let twice = [
        "database_clusters:\n  - name: db\n    memory: 1GiB\n    databases:\n      - name: a\n  \
         - name: db\n    memory: 1GiB\n    databases:\n      - name: b\n",
        "volumes:\n  - name: data\n  - name: data\n",
    ];
    for entries in twice {
        let source = project_of_machines(1, entries);
        let error = read_source(&source).expect_err("twice");
        assert!(
            atomos_error::said(&error).contains("data")
                || atomos_error::said(&error).contains("db"),
            "{}",
            atomos_error::said(&error)
        );
    }
    let workload = format!(
        "  - name: web\n    image: {IMAGE}\n    minimum_replicas: 2\n    maximum_replicas: 2\n    memory: 64MiB\n"
    );
    let source = project_of_machines(2, &format!("workloads:\n{workload}{workload}"));
    let error = read_source(&source).expect_err("two workloads of one name");
    assert!(atomos_error::said(&error).contains("web"));
}

/// The project with one workload called `name`.
fn workload_called(name: &str) -> String {
    project_of_machines(
        2,
        &format!(
            "workloads:\n  - name: {name}\n    image: {IMAGE}\n    minimum_replicas: 2\n    maximum_replicas: 2\n    memory: 64MiB\n"
        ),
    )
}

/// Technique: equivalence partitioning of a workload's name. Oracle: §4.3
/// -- a workload's name is `<name>.<domain>` and its identity's last part,
/// so it is no machine's, network's or network subdomain's, no plane
/// service's, no name a standard reserves, and not atomos's own prefix.
#[test]
fn a_workload_takes_no_name_the_project_or_the_platform_uses() {
    taken_as_valid(&workload_called("shop"));
    for name in ["alpha", "kiosk", "lan", "hq", "atomos-relay"]
        .into_iter()
        .chain(RESERVED.iter().map(|(name, _)| *name))
    {
        let source = workload_called(name);
        let invalid = refusal_of_project(&source);
        assert_eq!(invalid.field, "workloads.name", "{name}");
        assert_eq!(
            invalid.location.line,
            last_line_of(&source, &format!("- name: {name}")),
            "{name}"
        );
    }
}

/// Technique: specification-based, the list read back. Oracle: the
/// platform's own hostnames (§5.3, §5.6, §7: `id`, `mail`, `telemetry`) and
/// the names standards give a domain's hosts (WPAD, ISATAP, Autodiscover,
/// Autoconfig, MTA-STS, OpenPGP's web key directory) -- each in the one
/// list, with its reason, and `reserved` answering it.
#[test]
fn the_reserved_names_are_one_list_each_with_its_reason() {
    for name in [
        "id",
        "mail",
        "telemetry",
        "wpad",
        "isatap",
        "autodiscover",
        "autoconfig",
        "mta-sts",
        "openpgpkey",
    ] {
        let why = reserved(name).unwrap_or_else(|| panic!("{name} is not reserved"));
        assert!(why.split_whitespace().count() >= 4, "{name}: {why}");
    }
    assert_eq!(reserved("shop"), None);
    let mut names: Vec<&str> = RESERVED.iter().map(|(name, _)| *name).collect();
    let count = names.len();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), count, "each reserved name once");
}

/// Technique: boundary values and equivalence partitioning of S3's bucket
/// names. Oracle: Amazon S3's "General purpose bucket naming rules" -- at
/// least three characters, lower case, and none of the prefixes and
/// suffixes S3 keeps for itself.
#[test]
fn a_bucket_s_name_follows_s3_s_rules() {
    let bucket = |name: &str| project_of_machines(1, &format!("buckets:\n  - name: {name}\n"));
    assert_eq!(SHORTEST, 3);
    taken_as_valid(&bucket("abc"));
    assert_eq!(refusal_of_project(&bucket("ab")).field, "buckets.name");
    for (affix, word, _) in S3_RESERVED {
        let name = match affix {
            Affix::Prefix => format!("{word}media"),
            Affix::Suffix => format!("media{word}"),
        };
        let source = bucket(&name);
        let error = read_source(&source).expect_err(&name);
        assert_eq!(error.field(), "buckets.name", "{name}");
    }
}

/// Technique: equivalence partitioning of an entry's name against the
/// bindings. Oracle: research `platform-services.md` §6 -- a reference is
/// found below `/bindings/`, a database at `database`, the login at `login`,
/// a use at `uses-<workload>`, a store and a bucket at their own names; an
/// entry named as another's binding is refused.
#[test]
fn an_entry_takes_no_other_reference_s_binding() {
    for name in ["database", "login", "identity", "uses-search"] {
        let source = project_of_machines(1, &format!("buckets:\n  - name: {name}\n"));
        assert_eq!(refusal_of_project(&source).field, "buckets.name", "{name}");
    }
    taken_as_valid(&project_of_machines(
        1,
        "buckets:\n  - name: databases-export\n",
    ));
}

/// Technique: consistency check of the documentation against the code.
/// Oracle: the one list -- every reserved name is named on the schema's
/// page, where a person reads which names a workload may not take.
#[test]
fn the_schema_s_page_names_every_reserved_name() {
    let page = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/schema/README.md"
    ))
    .expect("the schema's page");
    let section = page
        .split_once("## A workload keeps its data in entries of their own")
        .expect("the workloads' section")
        .1;
    for (name, _) in RESERVED {
        assert!(section.contains(&format!("`{name}`")), "{name}");
    }
}

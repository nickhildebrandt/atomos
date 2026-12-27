// SPDX-License-Identifier: Apache-2.0

//! A workload's references (research `platform-services.md` §4.1, §4.3;
//! DDS-006; decision 0230): a reference names what its own lines created
//! and creates nothing; one entry is one workload's; the trust classes never
//! share; a cluster's databases are one workload's or one consistency
//! group's.

use std::fmt::Write as _;

use atomos_config::schema::buckets::Bucket;
use atomos_config::schema::workloads::Workload;
use atomos_config::workload::{Context, Declared, Platform, Trust};

use super::{
    IMAGE, contradiction_of, line_of, project_of_machines, refusal_of_project, taken_as_valid,
};

/// One workload `name` with the lines `lines` after its memory.
fn workload(name: &str, lines: &str) -> String {
    format!("  - name: {name}\n    image: {IMAGE}\n    memory: 256MiB\n{lines}")
}

/// A cluster `db` of the databases `databases`, an evicting store `cache`,
/// a bucket `media` and a volume `files`.
fn referable(databases: &[&str]) -> String {
    let mut text =
        String::from("database_clusters:\n  - name: db\n    memory: 1GiB\n    databases:\n");
    for database in databases {
        writeln!(text, "      - name: {database}").expect("written to a string");
    }
    text.push_str(
        "key_value_stores:\n  - name: cache\n    memory: 64MiB\n    evicting: true\nbuckets:\n  \
         - name: media\nvolumes:\n  - name: files\n",
    );
    text
}

/// Technique: equivalence partitioning, a reference to each kind of entry
/// nobody wrote. Oracle: §4.1 -- a reference creates nothing; it is refused
/// at its line, naming what the project writes.
#[test]
fn a_reference_to_what_nobody_wrote_is_refused_at_its_line() {
    for (lines, field, missing) in [
        (
            "    database: orders\n    migrations: { at_start: true }\n",
            "workloads.database",
            "orders",
        ),
        (
            "    key_value_stores: [sessions]\n    minimum_replicas: 2\n    maximum_replicas: 2\n",
            "workloads.key_value_stores",
            "sessions",
        ),
        (
            "    buckets: [photos]\n    minimum_replicas: 2\n    maximum_replicas: 2\n",
            "workloads.buckets",
            "photos",
        ),
        (
            "    mounts:\n      - volume: uploads\n        path: /srv\n",
            "workloads.mounts.volume",
            "uploads",
        ),
        (
            "    minimum_replicas: 2\n    maximum_replicas: 2\n    uses:\n      - workload: billing\n",
            "workloads.uses.workload",
            "billing",
        ),
    ] {
        let source = project_of_machines(
            1,
            &format!(
                "{}workloads:\n{}",
                referable(&["shop"]),
                workload("web", lines)
            ),
        );
        let invalid = refusal_of_project(&source);
        assert_eq!(invalid.field, field, "{missing}");
        assert_eq!(
            invalid.location.line,
            line_of(&source, missing),
            "{missing}"
        );
        assert_eq!(
            invalid.problem, "a reference to what nobody wrote",
            "{missing}"
        );
    }
}

/// Technique: equivalence partitioning. Oracle: §4.1 -- an entry no
/// workload refers to is valid: what keeps data exists because its lines
/// say so, and an outside system may be its one user.
#[test]
fn an_entry_nobody_refers_to_is_valid() {
    let project = taken_as_valid(&project_of_machines(1, &referable(&["shop", "reports"])));
    assert_eq!(project.database_clusters[0].databases.value.len(), 2);
}

/// Technique: equivalence partitioning over each kind of entry. Oracle:
/// DDS-006 and decision 0230 -- one database is one workload's, and so is
/// every entry: a second workload's reference is refused naming the first.
#[test]
fn an_entry_is_one_workload_s() {
    for (lines, field) in [
        (
            "    database: shop\n    migrations: { at_start: true }\n",
            "workloads.database",
        ),
        (
            "    key_value_stores: [cache]\n    minimum_replicas: 2\n    maximum_replicas: 2\n",
            "workloads.key_value_stores",
        ),
        (
            "    buckets: [media]\n    minimum_replicas: 2\n    maximum_replicas: 2\n",
            "workloads.buckets",
        ),
    ] {
        let source = project_of_machines(
            1,
            &format!(
                "{}workloads:\n{}{}",
                referable(&["shop"]),
                workload("web", lines),
                workload("admin", lines)
            ),
        );
        let contradiction = contradiction_of(&source);
        assert_eq!(contradiction.primary.field, field);
        assert!(
            contradiction.problem.contains("\"web\""),
            "{}",
            contradiction.problem
        );
        assert!(
            contradiction.problem.contains("\"admin\""),
            "{}",
            contradiction.problem
        );
        assert!(contradiction.related[0].location.line < contradiction.primary.location.line);
    }
}

/// Technique: decision table of DDS-006's consistency groups. Oracle: a
/// cluster's databases are one workload's, or one consistency group's --
/// workloads joined by uses restored `together` (Q-362 as amended).
///
/// Verifies: DDS-006.
#[test]
fn a_cluster_s_databases_are_one_consistency_group_s() {
    let two = |restore: &str| {
        project_of_machines(
            1,
            &format!(
                "{}workloads:\n{}{}",
                referable(&["shop", "billing"]),
                workload(
                    "shop",
                    &format!(
                        "    minimum_replicas: 2\n    maximum_replicas: 2\n    database: shop\n    migrations: {{ at_start: true }}\n    \
                         uses:\n      - workload: billing\n{restore}"
                    )
                ),
                workload(
                    "billing",
                    "    minimum_replicas: 2\n    maximum_replicas: 2\n    database: billing\n    migrations: { at_start: true }\n"
                )
            ),
        )
    };
    taken_as_valid(&two("        restore: together\n"));
    let apart = two("        restore: apart\n");
    let contradiction = contradiction_of(&apart);
    assert_eq!(contradiction.primary.field, "workloads.database");
    assert!(
        contradiction.problem.contains("not restored together"),
        "{}",
        contradiction.problem
    );
}

/// Technique: cause-effect graphing of `restore`. Oracle: per-service
/// restore §4.2 -- `restore` is a choice only where both workloads keep
/// data that is backed up; written elsewhere it is refused at its line.
#[test]
fn restore_is_written_only_where_both_keep_backed_up_data() {
    let source = project_of_machines(
        1,
        &format!(
            "workloads:\n{}{}",
            workload(
                "web",
                "    minimum_replicas: 2\n    maximum_replicas: 2\n    uses:\n      - workload: api\n        restore: together\n"
            ),
            workload("api", "    minimum_replicas: 2\n    maximum_replicas: 2\n")
        ),
    );
    let invalid = refusal_of_project(&source);
    assert_eq!(invalid.field, "workloads.uses.restore");
    assert_eq!(invalid.location.line, line_of(&source, "restore: together"));
}

/// Technique: error guessing. Oracle: a workload reaches itself without a
/// line, so a use of itself is refused.
#[test]
fn a_workload_does_not_use_itself() {
    let source = project_of_machines(
        1,
        &format!(
            "workloads:\n{}",
            workload(
                "web",
                "    minimum_replicas: 2\n    maximum_replicas: 2\n    uses:\n      - workload: web\n"
            )
        ),
    );
    assert_eq!(refusal_of_project(&source).field, "workloads.uses.workload");
}

/// Technique: cause-effect graphing. Oracle: DAS-206 -- a database a
/// workload refers to is reached by certificate alone; a password beside
/// such a reference is refused naming both lines, and is taken on a
/// database only outside systems reach.
///
/// Verifies: DAS-206, S-SECRET-4.
#[test]
fn a_password_is_for_an_outside_system_alone() {
    let cluster = "database_clusters:\n  - name: db\n    memory: 1GiB\n    databases:\n      - \
                   name: shop\n        reachable_from: [lan]\n        password_authentication: \
                   scram-sha-256\n";
    taken_as_valid(&project_of_machines(1, cluster));
    let source = project_of_machines(
        1,
        &format!(
            "{cluster}workloads:\n{}",
            workload(
                "shop",
                "    minimum_replicas: 2\n    maximum_replicas: 2\n    database: shop\n    migrations: { at_start: true }\n"
            )
        ),
    );
    let contradiction = contradiction_of(&source);
    assert_eq!(
        contradiction.primary.location.line,
        line_of(&source, "database: shop")
    );
    assert_eq!(
        contradiction.related[0].location.line,
        line_of(&source, "password_authentication")
    );
}

/// Technique: equivalence partitioning. Oracle: a reference names a thing
/// the project declares -- `reachable_from` names one of its networks.
#[test]
fn a_database_is_reached_from_a_network_of_the_project() {
    let source = project_of_machines(
        1,
        "database_clusters:\n  - name: db\n    memory: 1GiB\n    databases:\n      - name: shop\n        \
         reachable_from: [office]\n",
    );
    let invalid = refusal_of_project(&source);
    assert_eq!(invalid.field, "database_clusters.databases.reachable_from");
    assert_eq!(invalid.location.line, line_of(&source, "reachable_from"));
}

/// Technique: equivalence partitioning. Oracle: Q-365 -- a workload's
/// identity is in the project's trust domain, its domain: a project with
/// workloads and no domain is refused at the first.
#[test]
fn a_project_with_workloads_writes_its_domain() {
    let source = project_of_machines(
        1,
        &format!(
            "workloads:\n{}",
            workload("web", "    minimum_replicas: 2\n    maximum_replicas: 2\n")
        ),
    )
    .replace("domain: office.example.com\n", "")
    .replace("    subdomain: hq\n", "");
    let invalid = refusal_of_project(&source);
    assert_eq!(invalid.field, "workloads");
    assert_eq!(invalid.location.line, line_of(&source, "- name: web"));
}

/// Technique: equivalence partitioning of the trust classes, the model
/// built in code. Oracle: §3.3 -- a module's workloads and entries take the
/// one constructor with their trust a parameter; the project's never share
/// an entry with the plane's (DDS-006), and the same lines checked as the
/// plane's or the project's are refused alike.
///
/// Verifies: DDS-006.
#[test]
fn the_plane_and_the_project_never_share_an_entry() {
    let project = taken_as_valid(&format!("{}plane: alpha\n", project_of_machines(1, "")));
    let context = Context::of(&project, &[]);
    // Read together, so that each part is one the rules take; declared
    // apart below, the bucket by a module and the workload by the project.
    let both = taken_as_valid(&super::project_of_machines(
        1,
        &format!(
            "buckets:\n  - name: telemetry-traces\nworkloads:\n{}",
            workload(
                "shop",
                "    minimum_replicas: 2\n    maximum_replicas: 2\n    buckets: [telemetry-traces]\n"
            )
        ),
    ));
    let plane_source = both.buckets;
    let project_source = both.workloads;
    let plane = Declared {
        trust: Trust::Plane,
        file: "the telemetry module",
        workloads: &[],
        database_clusters: &[],
        key_value_stores: &[],
        buckets: &plane_source,
        volumes: &[],
    };
    let ours = Declared {
        trust: Trust::Project,
        file: atomos_config::project::FILE,
        workloads: &project_source,
        database_clusters: &[],
        key_value_stores: &[],
        buckets: &[],
        volumes: &[],
    };
    let error = Platform::of(&context, &[plane, ours]).expect_err("a reference across trust");
    assert_eq!(error.field(), "workloads.buckets");
    assert!(
        atomos_error::said(&error).contains("plane"),
        "{}",
        atomos_error::said(&error)
    );

    // The plane's own reference to its own bucket is taken, its workload
    // named under `/plane/`.
    let plane_workloads: Vec<Workload> = project_source;
    let plane_buckets: Vec<Bucket> = plane_source;
    let alone = Declared {
        trust: Trust::Plane,
        file: "the telemetry module",
        workloads: &plane_workloads,
        database_clusters: &[],
        key_value_stores: &[],
        buckets: &plane_buckets,
        volumes: &[],
    };
    let platform = Platform::of(&context, &[alone]).expect("the plane's own");
    assert_eq!(platform.workloads[0].declaration.trust, Trust::Plane);
}

/// Technique: equivalence partitioning. Oracle: one namespace across the
/// declarers: a module's entry and the project's of one name are refused,
/// as two of the project's are.
#[test]
fn a_name_is_one_thing_across_the_declarers() {
    let project = taken_as_valid(&project_of_machines(1, "volumes:\n  - name: traces\n"));
    let context = Context::of(&project, &[]);
    let plane = Declared {
        trust: Trust::Plane,
        file: "the telemetry module",
        workloads: &[],
        database_clusters: &[],
        key_value_stores: &[],
        buckets: &[],
        volumes: &project.volumes,
    };
    let ours = Declared::by_the_project(&project, atomos_config::project::FILE);
    let error = Platform::of(&context, &[plane, ours]).expect_err("one name twice");
    assert!(atomos_error::said(&error).contains("traces"));
}

/// Technique: error guessing -- two workloads joined only through one that
/// keeps nothing. Oracle: DDS-006 -- a cluster's databases are one
/// consistency group's, and a use where `restore` is no choice joins
/// nothing: `shop` and `billing`, each calling a stateless `auth`, are not
/// one group, and their databases in one cluster are refused.
///
/// Verifies: DDS-006.
#[test]
fn a_workload_that_keeps_nothing_joins_no_consistency_group() {
    let source = project_of_machines(
        1,
        &format!(
            "{}workloads:\n{}{}{}",
            referable(&["shop", "billing"]),
            workload(
                "shop",
                "    minimum_replicas: 2\n    maximum_replicas: 2\n    database: shop\n    migrations: { at_start: true }\n    \
                 uses:\n      - workload: auth\n"
            ),
            workload(
                "billing",
                "    minimum_replicas: 2\n    maximum_replicas: 2\n    database: billing\n    migrations: { at_start: true }\n    \
                 uses:\n      - workload: auth\n"
            ),
            workload("auth", "    minimum_replicas: 2\n    maximum_replicas: 2\n")
        ),
    );
    let contradiction = contradiction_of(&source);
    assert_eq!(contradiction.primary.field, "workloads.database");
    assert!(
        contradiction.problem.contains("not restored together"),
        "{}",
        contradiction.problem
    );
}

/// Technique: equivalence partitioning of what an outside system's lines
/// do. Oracle: rules.md, nothing written where nothing is meant -- a
/// password with no network to present it from does nothing, and a network
/// named twice says nothing twice; each is refused at its line.
#[test]
fn an_outside_system_s_lines_each_do_something() {
    let database = |lines: &str| {
        project_of_machines(
            1,
            &format!(
                "database_clusters:\n  - name: db\n    memory: 1GiB\n    databases:\n      - \
                 name: reports\n{lines}"
            ),
        )
    };
    let alone = database("        password_authentication: scram-sha-256\n");
    let invalid = refusal_of_project(&alone);
    assert_eq!(
        invalid.field,
        "database_clusters.databases.password_authentication"
    );
    assert_eq!(
        invalid.location.line,
        line_of(&alone, "password_authentication")
    );
    let twice = database("        reachable_from: [lan, lan]\n");
    assert_eq!(
        refusal_of_project(&twice).field,
        "database_clusters.databases.reachable_from"
    );
}

/// Technique: boundary values of a name with a database. Oracle: DNS's
/// 63-character label and PostgreSQL's 63-byte identifier -- the longest
/// name derived of a workload with a database, `<name>-database-rw`, fits
/// one: 51 characters are taken, 52 refused.
#[test]
fn a_workload_with_a_database_is_named_short_enough_for_its_derived_names() {
    assert_eq!(atomos_database_terms::NAME_WITH_A_DATABASE, 51);
    let named = |length: usize| {
        let name = format!("s{}", "x".repeat(length - 1));
        project_of_machines(
            1,
            &format!(
                "{}workloads:\n{}",
                referable(&["shop"]),
                workload(
                    &name,
                    "    minimum_replicas: 2\n    maximum_replicas: 2\n    database: shop\n    migrations: { at_start: true }\n"
                )
            ),
        )
    };
    taken_as_valid(&named(51));
    assert_eq!(refusal_of_project(&named(52)).field, "workloads.name");
}

/// Technique: equivalence partitioning of the trust classes' names.
/// Oracle: §3.3 and §12.2 -- the plane's own workloads take atomos's prefix
/// and the names its services answer, which a project's may not.
#[test]
fn the_plane_takes_the_names_reserved_for_it() {
    let project = taken_as_valid(&format!("{}plane: alpha\n", project_of_machines(1, "")));
    let context = Context::of(&project, &[]);
    for name in ["atomos-mail-relay", "id"] {
        let mut renamed = taken_as_valid(&project_of_machines(
            1,
            &format!(
                "workloads:\n{}",
                workload(
                    "relay",
                    "    minimum_replicas: 2\n    maximum_replicas: 2\n"
                )
            ),
        ))
        .workloads;
        renamed[0].name.value = name.to_owned();
        let as_the = |trust: Trust| Declared {
            trust,
            file: "the relay's module",
            workloads: &renamed,
            database_clusters: &[],
            key_value_stores: &[],
            buckets: &[],
            volumes: &[],
        };
        Platform::of(&context, &[as_the(Trust::Plane)])
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        let error = Platform::of(&context, &[as_the(Trust::Project)]).expect_err(name);
        assert_eq!(error.field(), "workloads.name", "{name}");
    }
}

/// Technique: equivalence partitioning of what keeps data that is backed
/// up, other than a database. Oracle: per-service restore §4.2 -- a store
/// that does not evict, a bucket and a volume keep data that is backed up
/// unless written out of the backup, so `restore` to a workload with a
/// database is a choice beside each and is taken; beside a store that
/// evicts or an entry written out of the backup it is refused at its line,
/// naming what is written.
#[test]
fn restore_applies_beside_every_entry_that_is_backed_up() {
    let source = |keeping: &str, entries: &str, restore: &str| {
        project_of_machines(
            1,
            &format!(
                "database_clusters:\n  - name: db\n    memory: 1GiB\n    databases:\n      - \
                 name: api\n{entries}workloads:\n{}{}",
                workload(
                    "web",
                    &format!(
                        "{keeping}    uses:\n      - workload: api\n        restore: {restore}\n"
                    )
                ),
                workload(
                    "api",
                    "    minimum_replicas: 2\n    maximum_replicas: 2\n    database: api\n    migrations: { at_start: true }\n"
                )
            ),
        )
    };
    let store = |more: &str| {
        format!(
            "key_value_stores:\n  - name: queue\n    memory: 64MiB\n    evicting: false\n{more}"
        )
    };
    let bucket = |more: &str| format!("buckets:\n  - name: media\n{more}");
    let volume = |more: &str| format!("volumes:\n  - name: files\n{more}");
    let stores =
        "    minimum_replicas: 2\n    maximum_replicas: 2\n    key_value_stores: [queue]\n";
    let buckets = "    minimum_replicas: 2\n    maximum_replicas: 2\n    buckets: [media]\n";
    let mounts = "    mounts:\n      - volume: files\n        path: /srv/files\n";
    for (keeping, entries) in [
        (stores, store("")),
        (buckets, bucket("")),
        (mounts, volume("")),
    ] {
        taken_as_valid(&source(keeping, &entries, "together"));
    }
    for (keeping, entries) in [
        (
            "    minimum_replicas: 2\n    maximum_replicas: 2\n    key_value_stores: [cache]\n",
            "key_value_stores:\n  - name: cache\n    memory: 64MiB\n    evicting: true\n"
                .to_owned(),
        ),
        (stores, store("    backed_up: false\n")),
        (buckets, bucket("    backed_up: false\n")),
        (mounts, volume("    backed_up: false\n")),
    ] {
        let written = source(keeping, &entries, "apart");
        let invalid = refusal_of_project(&written);
        assert_eq!(invalid.field, "workloads.uses.restore", "{entries}");
        assert_eq!(invalid.found, "apart", "{entries}");
        assert_eq!(invalid.location.line, line_of(&written, "restore: apart"));
    }
}

/// Technique: metamorphic testing, the direction of a use. Oracle: DDS-006
/// -- a consistency group is the workloads joined by uses restored
/// together, whichever of the two writes the use: the second workload's
/// use of the first joins them as the first's use of the second does.
#[test]
fn a_use_joins_its_two_workloads_whichever_writes_it() {
    let source = project_of_machines(
        1,
        &format!(
            "{}workloads:\n{}{}",
            referable(&["shop", "billing"]),
            workload(
                "shop",
                "    minimum_replicas: 2\n    maximum_replicas: 2\n    database: shop\n    migrations: { at_start: true }\n"
            ),
            workload(
                "billing",
                "    minimum_replicas: 2\n    maximum_replicas: 2\n    database: billing\n    migrations: { at_start: true }\n    \
                 uses:\n      - workload: shop\n        restore: together\n"
            )
        ),
    );
    taken_as_valid(&source);
}

/// Technique: error guessing, a use across the trust classes. Oracle:
/// §3.3 -- a project's workload reaches the plane through the platform
/// services' references, never as another workload; the use is refused at
/// its line, naming the class of the workload used.
#[test]
fn a_workload_uses_no_workload_of_the_other_trust_class() {
    let project = taken_as_valid(&format!("{}plane: alpha\n", project_of_machines(1, "")));
    let context = Context::of(&project, &[]);
    let both = taken_as_valid(&project_of_machines(
        1,
        &format!(
            "workloads:\n{}{}",
            workload(
                "shop",
                "    minimum_replicas: 2\n    maximum_replicas: 2\n    uses:\n      - workload: collector\n"
            ),
            workload(
                "collector",
                "    minimum_replicas: 2\n    maximum_replicas: 2\n"
            )
        ),
    ));
    let (ours, theirs): (Vec<Workload>, Vec<Workload>) = both
        .workloads
        .into_iter()
        .partition(|workload| workload.name.value == "shop");
    let plane = Declared {
        trust: Trust::Plane,
        file: "the telemetry module",
        workloads: &theirs,
        database_clusters: &[],
        key_value_stores: &[],
        buckets: &[],
        volumes: &[],
    };
    let project_s = Declared {
        trust: Trust::Project,
        file: atomos_config::project::FILE,
        workloads: &ours,
        database_clusters: &[],
        key_value_stores: &[],
        buckets: &[],
        volumes: &[],
    };
    let error = Platform::of(&context, &[plane, project_s]).expect_err("a use across trust");
    assert_eq!(error.field(), "workloads.uses.workload");
    let said = atomos_error::said(&error);
    assert!(said.contains("\"collector\", the plane's"), "{said}");
}

/// Technique: equivalence partitioning of what a refusal of an unresolved
/// reference names: entries of the kind written, and none. Oracle: §4.1 --
/// the refusal names what the project writes of that kind, so that a typing
/// error is seen beside the name meant; where it writes none, it says so.
#[test]
fn an_unresolved_reference_names_what_is_written_of_its_kind() {
    let refused = |entries: &str| {
        refusal_of_project(&project_of_machines(
            1,
            &format!(
                "{entries}workloads:\n{}",
                workload(
                    "web",
                    "    minimum_replicas: 2\n    maximum_replicas: 2\n    buckets: [photos]\n"
                )
            ),
        ))
    };
    let some = refused("buckets:\n  - name: media\n  - name: videos\n");
    assert_eq!(
        some.found,
        "\"photos\"; the buckets written are media, videos"
    );
    let none = refused("");
    assert_eq!(none.found, "\"photos\"; the buckets written are none");
}

// SPDX-License-Identifier: Apache-2.0

//! Every field of the workloads and their entries, partitioned by its class
//! (decision 0100; research `platform-services.md` §4.3): a fact refused
//! absent, a choice taken as written, the standard refused written, a
//! consequence refused written, a field of a later row not read, and a
//! removed spelling refused at its line naming the decision.

use super::{
    IMAGE, contradiction_of, last_line_of, line_of, project_of_machines, read_source,
    refusal_of_project, taken_as_valid,
};

/// A workload and the entries it refers to, every choice written, on two
/// machines: the valid representative every partition departs from.
fn shop_on(machines: usize) -> String {
    let placed = |text: &'static str| if machines > 1 { text } else { "" };
    project_of_machines(
        machines,
        &format!(
            "database_clusters:
  - name: shop-db
{}    memory: 1GiB
    databases:
      - name: shop
        extensions: [pg_trgm]
key_value_stores:
  - name: shop-cache
    memory: 256MiB
    evicting: true
buckets:
  - name: shop-media
volumes:
  - name: shop-uploads
{}workloads:
  - name: shop
    image: {IMAGE}
    memory: 512MiB
    database: shop
    migrations: {{ command: [/app/migrate] }}
    key_value_stores: [shop-cache]
    buckets: [shop-media]
    mounts:
      - volume: shop-uploads
        path: /srv/uploads
",
            placed("    machines: [alpha, beta]\n"),
            placed("    machines: [alpha]\n"),
        ),
    )
}

/// Technique: equivalence partitioning, the valid class. Oracle: the
/// study's §4.3 table -- every choice and every fact written, no
/// consequence -- is a project the rules take, on one machine and on two.
#[test]
fn every_choice_and_fact_written_is_taken() {
    for machines in [1, 2] {
        let project = taken_as_valid(&shop_on(machines));
        assert_eq!(project.workloads.len(), 1);
        assert_eq!(project.database_clusters[0].databases.value.len(), 1);
    }
}

/// Technique: equivalence partitioning, a fact left out. Oracle: §4.3,
/// `image` and `evicting` are facts with no standard, refused absent at the
/// entry that leaves them out.
#[test]
fn a_fact_left_out_is_refused() {
    let source = project_of_machines(
        1,
        "workloads:\n  - name: shop\n    minimum_replicas: 2\n    maximum_replicas: 2\n    memory: 512MiB\n",
    );
    let error = read_source(&source).expect_err("a workload with no image");
    assert!(
        atomos_error::said(&error).contains("image"),
        "{}",
        atomos_error::said(&error)
    );
    let source = project_of_machines(
        1,
        "key_value_stores:\n  - name: shop-cache\n    memory: 256MiB\n",
    );
    let error = read_source(&source).expect_err("a store that does not say whether it evicts");
    assert!(
        atomos_error::said(&error).contains("evicting"),
        "{}",
        atomos_error::said(&error)
    );
}

/// Technique: equivalence partitioning, the standard written. Oracle:
/// rules.md D6 -- what keeps data is backed up, and `backed_up: true`
/// states nothing -- refused on a volume, a bucket and a store that does
/// not evict, each at its line.
#[test]
fn the_standard_written_is_refused_at_its_line() {
    for (entry, block) in [
        ("volumes:\n  - name: data\n    backed_up: true\n", "volumes"),
        (
            "buckets:\n  - name: media\n    backed_up: true\n",
            "buckets",
        ),
        (
            "key_value_stores:\n  - name: queue\n    memory: 64MiB\n    evicting: false\n    \
             backed_up: true\n",
            "key_value_stores",
        ),
    ] {
        let source = project_of_machines(1, entry);
        let invalid = refusal_of_project(&source);
        assert_eq!(invalid.field, format!("{block}.backed_up"));
        assert_eq!(invalid.location.line, line_of(&source, "backed_up: true"));
        assert_eq!(invalid.problem, "the standard written");
    }
}

/// Technique: equivalence partitioning, a consequence written. Oracle:
/// §4.3 -- where data lives with one machine, a database's limit where its
/// cluster holds one, and a workload's copies where it mounts a volume
/// follow from other lines, and written they are refused.
#[test]
fn a_consequence_written_is_refused() {
    let source = project_of_machines(1, "volumes:\n  - name: data\n    machines: [alpha]\n");
    let invalid = refusal_of_project(&source);
    assert_eq!(invalid.field, "volumes.machines");
    assert!(invalid.problem.starts_with("a consequence written"));

    let source = project_of_machines(
        1,
        "database_clusters:\n  - name: db\n    memory: 1GiB\n    databases:\n      \
         - name: shop\n        connection_limit: 20\n",
    );
    let invalid = refusal_of_project(&source);
    assert_eq!(
        invalid.field,
        "database_clusters.databases.connection_limit"
    );
    assert_eq!(invalid.location.line, line_of(&source, "connection_limit"));

    let source = shop_on(1).replace(
        "    memory: 512MiB\n",
        "    memory: 512MiB\n    minimum_replicas: 2\n    maximum_replicas: 2\n",
    );
    let contradiction = contradiction_of(&source);
    assert_eq!(contradiction.primary.field, "workloads.minimum_replicas");
    assert_eq!(
        contradiction.primary.location.line,
        line_of(&source, "minimum_replicas: 2")
    );
    assert_eq!(
        contradiction.related[0].location.line,
        line_of(&source, "- volume: shop-uploads")
    );
    // The sentence that refuses it says why, and the way to more copies.
    for said in [
        "a workload that keeps its state on a volume runs once",
        "no more copies under load either (decision 0431)",
        "keep its state in a database, a key-value store or a bucket",
    ] {
        assert!(
            contradiction.remedy.contains(said),
            "{said}: {}",
            contradiction.remedy
        );
    }
    // The most alone beside the mount: refused at its own line.
    let source = shop_on(1).replace(
        "    memory: 512MiB\n",
        "    memory: 512MiB\n    maximum_replicas: 8\n",
    );
    let contradiction = contradiction_of(&source);
    assert_eq!(contradiction.primary.field, "workloads.maximum_replicas");
    assert_eq!(
        contradiction.primary.location.line,
        line_of(&source, "maximum_replicas: 8")
    );
}

/// Technique: equivalence partitioning, a field of a later row. Oracle:
/// the brief's scope -- `http`, `environment`, `reaches` and the rest are
/// not read in part 1, and a key not read is refused, never ignored; a
/// bucket has no placement (roadmap M23).
#[test]
fn a_field_not_read_is_refused_not_ignored() {
    for (extra, key) in [
        ("    http: 8080\n", "http"),
        ("    environment: {}\n", "environment"),
        ("    reaches: []\n", "reaches"),
        ("    starts_as: root\n", "starts_as"),
    ] {
        let source = shop_on(1).replace(
            "    memory: 512MiB\n",
            &format!("    memory: 512MiB\n{extra}"),
        );
        let error = read_source(&source).expect_err(key);
        assert!(
            atomos_error::said(&error).contains(key),
            "{key}: {}",
            atomos_error::said(&error)
        );
    }
    let source = shop_on(1).replace(
        "  - name: shop-media\n",
        "  - name: shop-media\n    machine: alpha\n",
    );
    let error = read_source(&source).expect_err("a bucket placed");
    assert!(atomos_error::said(&error).contains("machine"));
}

/// Technique: error guessing, the spelling removed. Oracle: the owner's
/// decision of 2026-12-22, 21:39 -- a cluster has no `postgresql` field,
/// and a written one is refused at its line naming the decision, as a
/// removed spelling is (decision 0082).
#[test]
fn a_written_postgresql_major_is_refused_naming_the_decision() {
    let source = shop_on(1).replace(
        "  - name: shop-db\n",
        "  - name: shop-db\n    postgresql: 18\n",
    );
    let error = read_source(&source).expect_err("a written major");
    let said = atomos_error::said(&error);
    assert!(said.contains("postgresql"), "{said}");
    assert!(said.contains("2026-12-22, 21:39"), "{said}");
    assert!(
        said.contains(&format!(":{}", line_of(&source, "postgresql: 18"))),
        "{said}"
    );
}

/// Technique: boundary values. Oracle: decision 0100's "a count of zero
/// does nothing" -- `minimum_replicas: 0`, `maximum_replicas: 0` and
/// `connection_limit: 0` are refused, one is the least taken.
#[test]
fn a_count_of_zero_is_refused_and_one_is_taken() {
    let source = project_of_machines(
        2,
        &format!(
            "workloads:\n  - name: web\n    image: {IMAGE}\n    memory: 64MiB\n    \
             minimum_replicas: 0\n    maximum_replicas: 0\n"
        ),
    );
    let refused = refusal_of_project(&source);
    assert_eq!(refused.field, "workloads.minimum_replicas");
    assert_eq!(
        refused.location.line,
        line_of(&source, "minimum_replicas: 0")
    );
    let source = source.replace("minimum_replicas: 0", "minimum_replicas: 1");
    let refused = refusal_of_project(&source);
    assert_eq!(refused.field, "workloads.maximum_replicas");
    assert_eq!(
        refused.location.line,
        line_of(&source, "maximum_replicas: 0")
    );
    taken_as_valid(&source.replace("maximum_replicas: 0", "maximum_replicas: 1"));

    let source = project_of_machines(
        2,
        "database_clusters:\n  - name: db\n    machines: [alpha]\n    memory: 1GiB\n    databases:\n      - name: one\n        connection_limit: 0\n      - name: \
         two\n        connection_limit: 5\n",
    );
    assert_eq!(
        refusal_of_project(&source).field,
        "database_clusters.databases.connection_limit"
    );
    taken_as_valid(&source.replace("connection_limit: 0", "connection_limit: 1"));
}

/// Technique: equivalence partitioning of `migrations`' one source.
/// Oracle: DAS-1401 -- exactly one of `command` and `at_start: true`,
/// written beside `database` and nowhere else; `at_start: false` does
/// nothing and is refused.
#[test]
fn migrations_are_one_source_beside_a_database() {
    let base = shop_on(1);
    taken_as_valid(&base.replace(
        "migrations: { command: [/app/migrate] }",
        "migrations: { at_start: true }",
    ));
    for (written, why) in [
        (
            "migrations: { at_start: false }",
            "a field that does nothing",
        ),
        (
            "migrations: { command: [/app/migrate], at_start: true }",
            "two sources",
        ),
        ("migrations: {}", "no source"),
    ] {
        let source = base.replace("migrations: { command: [/app/migrate] }", written);
        let field = read_source(&source).expect_err(why).field().to_owned();
        assert!(field.starts_with("workloads.migrations"), "{why}: {field}");
    }
    let without = base.replace("    migrations: { command: [/app/migrate] }\n", "");
    let invalid = refusal_of_project(&without);
    assert_eq!(invalid.field, "workloads.migrations");
    assert_eq!(invalid.location.line, line_of(&without, "database: shop"));
    let stray = base.replace("    database: shop\n", "");
    let error = read_source(&stray).expect_err("migrations of no database");
    assert_eq!(error.field(), "workloads.migrations");
}

/// Technique: equivalence partitioning of a mount. Oracle: §4.3 -- a path
/// is absolute and mounted once, a volume mounted once.
#[test]
fn a_mount_is_an_absolute_path_once() {
    let base = shop_on(1);
    let relative = base.replace("path: /srv/uploads", "path: srv/uploads");
    assert_eq!(refusal_of_project(&relative).field, "workloads.mounts.path");
    let twice = base.replace(
        "        path: /srv/uploads\n",
        "        path: /srv/uploads\n      - volume: shop-uploads\n        path: /srv/other\n",
    );
    assert_eq!(
        read_source(&twice).expect_err("twice").field(),
        "workloads.mounts.volume"
    );
}

/// Technique: equivalence partitioning of a database's extensions.
/// Oracle: PostgreSQL's identifiers -- lower-case, at most 63 bytes -- each
/// named once; which extensions exist is the extension list's (roadmap
/// M5.85), not this reader's.
#[test]
fn an_extension_is_an_identifier_named_once() {
    let base = shop_on(1);
    taken_as_valid(&base.replace("[pg_trgm]", "[pg_trgm, postgis, \"uuid-ossp\"]"));
    for written in ["[pg_trgm, pg_trgm]", "[\"Robert'); DROP\"]", "[\"\"]"] {
        let source = base.replace("[pg_trgm]", written);
        assert_eq!(
            read_source(&source).expect_err(written).field(),
            "database_clusters.databases.extensions",
            "{written}"
        );
    }
    let long = format!("[{}]", "e".repeat(64));
    assert_eq!(
        read_source(&base.replace("[pg_trgm]", &long))
            .expect_err("64 bytes")
            .field(),
        "database_clusters.databases.extensions"
    );
}

/// Technique: boundary value analysis of a cluster's databases, none.
/// Oracle: §4.3 -- a cluster exists for the databases it holds; one
/// written with none is refused at its list, as every field written with
/// nothing is (rules.md, defaults and absence).
#[test]
fn a_cluster_holds_one_database_at_least() {
    let source = project_of_machines(
        1,
        "database_clusters:\n  - name: empty-db\n    memory: 1GiB\n    databases: []\n",
    );
    let invalid = refusal_of_project(&source);
    assert_eq!(invalid.field, "database_clusters.databases");
    assert_eq!(invalid.location.line, line_of(&source, "databases: []"));
}

/// Technique: equivalence partitioning of `migrations`' sources, two.
/// Oracle: DAS-1401 -- exactly one source; the refusal names the two
/// written. (None written, `{}`, is refused before, as every field written
/// with nothing is: rules.md, defaults and absence.)
#[test]
fn migrations_of_two_sources_name_both() {
    let source = shop_on(1).replace(
        "migrations: { command: [/app/migrate] }",
        "migrations: { command: [/app/migrate], at_start: true }",
    );
    let invalid = refusal_of_project(&source);
    assert_eq!(invalid.field, "workloads.migrations");
    assert_eq!(invalid.found, "`command` and `at_start`");
}

/// Technique: equivalence partitioning of `image`, by digest, by tag and no
/// reference, each declared by the project file and by a module in code.
/// Oracle: §4.3 -- `image` is a fact pinned by its digest, and §3.3 -- one
/// type, the same checks for every declarer: a tag, which its registry can
/// move, and what is no reference are refused at the line for the file and
/// by the constructor for a module.
#[test]
fn an_image_is_pinned_by_its_digest_whoever_declares_it() {
    use atomos_config::workload::{Context, Declared, Platform, Trust};

    let base = shop_on(1);
    for written in [
        "registry.example.org/shop:1.4",
        "registry.example.org//shop",
    ] {
        let source = base.replace(super::IMAGE, written);
        let invalid = refusal_of_project(&source);
        assert_eq!(invalid.field, "workloads.image", "{written}");
        assert_eq!(
            invalid.location.line,
            line_of(&source, written),
            "{written}"
        );

        let mut module = taken_as_valid(&project_of_machines(
            1,
            &format!(
                "workloads:\n  - name: collector\n    image: {IMAGE}\n    minimum_replicas: 2\n    maximum_replicas: 2\n"
            ),
        ));
        module.workloads[0]
            .image
            .as_mut()
            .expect("the registry's image")
            .value = written.to_owned();
        let plane = Declared {
            trust: Trust::Plane,
            file: "the telemetry module",
            workloads: &module.workloads,
            database_clusters: &[],
            key_value_stores: &[],
            buckets: &[],
            volumes: &[],
        };
        let error = Platform::of(&Context::of(&module, &[]), &[plane])
            .expect_err("a module's workload named by a tag");
        assert_eq!(error.field(), "workloads.image", "{written}");
    }
}

/// Technique: boundary values at the fewest. Oracle: decision 0431 -- the
/// most copies are never fewer than the fewest: one below is refused as a
/// contradiction of the two lines, the maximum's first; equal is taken, a
/// fixed count; one above is taken, the copies then following the load.
#[test]
fn the_most_copies_are_never_fewer_than_the_fewest() {
    let with = |most: u32| {
        project_of_machines(
            2,
            &format!(
                "workloads:\n  - name: web\n    image: {IMAGE}\n    memory: 64MiB\n    \
                 minimum_replicas: 3\n    maximum_replicas: {most}\n"
            ),
        )
    };
    let source = with(2);
    let contradiction = contradiction_of(&source);
    assert_eq!(contradiction.primary.field, "workloads.maximum_replicas");
    assert_eq!(
        contradiction.primary.location.line,
        line_of(&source, "maximum_replicas: 2")
    );
    assert_eq!(contradiction.related[0].field, "workloads.minimum_replicas");
    assert_eq!(
        contradiction.related[0].location.line,
        line_of(&source, "minimum_replicas: 3")
    );
    assert!(
        contradiction
            .remedy
            .contains("of at least the `minimum_replicas`"),
        "{}",
        contradiction.remedy
    );
    taken_as_valid(&with(3));
    taken_as_valid(&with(4));
}

/// Technique: equivalence partitioning of a workload's two sources of its
/// image (rules.md S-SHAPE-3): `image` alone, `local_image` alone, both and
/// neither. Oracle: Q-709 -- an image of a registry or one of the computer
/// that builds -- and S-SHAPE-3: exactly one is written, two or none refused
/// at the workload naming what is written.
#[test]
fn a_workload_names_its_image_by_exactly_one_of_its_two_sources() {
    use atomos_config::schema::workloads::Source;

    let local = shop_on(1).replace(
        &format!("image: {IMAGE}"),
        "local_image: localhost/shop:1.4",
    );
    let project = taken_as_valid(&local);
    assert!(matches!(
        project.workloads[0].source(),
        Some(Source::Local(name)) if name.value == "localhost/shop:1.4"
    ));
    let registry = taken_as_valid(&shop_on(1));
    assert!(matches!(
        registry.workloads[0].source(),
        Some(Source::Registry(image)) if image.value == IMAGE
    ));

    let both = shop_on(1).replace(
        &format!("image: {IMAGE}"),
        &format!("image: {IMAGE}\n    local_image: localhost/shop:1.4"),
    );
    let neither = shop_on(1).replace(&format!("    image: {IMAGE}\n"), "");
    for (source, found) in [(both, "`image` and `local_image`"), (neither, "neither")] {
        let invalid = refusal_of_project(&source);
        assert_eq!(invalid.field, "workloads.image");
        assert_eq!(invalid.found, found);
        assert_eq!(invalid.location.line, last_line_of(&source, "- name: shop"));
    }
}

/// Technique: equivalence partitioning of `local_image`: a name with its
/// tag taken, with a host and without one (the coordinator's ruling 5 (b),
/// 2026-12-28); one without a tag, one with a digest and one that would
/// read as the tool's option refused. Oracle: `atomos_oci::local::Name`'s grammar
/// -- the distribution specification's, with a tag -- refused at the line,
/// naming what is wrong.
#[test]
fn a_local_image_is_named_with_its_tag_and_refused_at_its_line_otherwise() {
    let with = |written: &str| {
        shop_on(1).replace(
            &format!("image: {IMAGE}"),
            &format!("local_image: {written}"),
        )
    };
    taken_as_valid(&with("registry.example.org/team/shop:2026-12-27"));
    taken_as_valid(&with("shop:1.4"));
    for (written, why) in [
        ("shop", "no tag"),
        (
            &format!("localhost/shop@sha256:{}", "0".repeat(64))[..],
            "names a digest",
        ),
        ("--output=/etc/x:1", "a part of its path"),
    ] {
        let source = with(written);
        let invalid = refusal_of_project(&source);
        assert_eq!(invalid.field, "workloads.local_image", "{written}");
        assert_eq!(
            invalid.location.line,
            line_of(&source, &format!("local_image: {written}")),
            "{written}"
        );
        assert!(invalid.found.contains(why), "{written}: {}", invalid.found);
    }
}

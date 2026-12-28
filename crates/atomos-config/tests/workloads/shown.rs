// SPDX-License-Identifier: Apache-2.0

//! What `atomos validate` prints of the workloads and their entries
//! (decision 0100: "derived, and printed with the line it follows from";
//! research `platform-services.md` §4.5): golden, against the copy kept in
//! `tests/golden/workloads/shown.txt`, rewritten with `ATOMOS_BLESS=1`.

use std::fmt::Write as _;
use std::path::Path;

use atomos_config::workload::shown;

use super::{IMAGE, line_of, project_of_machines, taken_as_valid};

/// A shop on two machines: a cluster, a store of each kind, a bucket, a
/// volume, and a workload that refers to each, beside a mailer it uses;
/// the shop states its objectives, which what it depends on inherits.
fn shop_with_mailer() -> String {
    project_of_machines(
        2,
        &format!(
            "database_clusters:
  - name: shop-db
    machines: [alpha, beta]
    memory: 1GiB
    databases:
      - name: shop
        extensions: [pg_trgm]
key_value_stores:
  - name: shop-cache
    memory: 256MiB
    evicting: true
  - name: shop-queue
    memory: 64MiB
    evicting: false
    machines: [alpha]
buckets:
  - name: shop-media
volumes:
  - name: shop-uploads
    machines: [alpha]
    backed_up: false
workloads:
  - name: shop
    image: {IMAGE}
    memory: 512MiB
    database: shop
    migrations: {{ command: [/app/migrate] }}
    key_value_stores: [shop-cache, shop-queue]
    buckets: [shop-media]
    mounts:
      - volume: shop-uploads
        path: /srv/uploads
    uses:
      - workload: mailer
    tolerable_downtime: 4h
    recovery_point: 15min
    confidentiality: high
  - name: mailer
    image: {IMAGE}
    memory: 128MiB
    minimum_replicas: 2
    maximum_replicas: 4
"
        ),
    )
}

/// Technique: golden comparison. Oracle: the copy reviewed when it was
/// blessed -- every workload's copies, placement, identity and each
/// reference's six derivations, every entry's four, what each needs to
/// continue (roadmap M5.23), the memory each machine is asked for, each
/// with the line it follows from; no section of a later row (ingress,
/// login, mail).
#[test]
fn what_validate_prints_of_the_workloads_is_the_golden_copy() {
    let source = shop_with_mailer();
    let project = taken_as_valid(&source);
    let shown = shown::of(&project, atomos_config::project::FILE, &[])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut printed = String::new();
    for said in &shown.said {
        printed.push_str(&said.to_string());
        printed.push('\n');
    }
    printed.push_str("--- findings\n");
    for finding in &shown.findings {
        let line = finding.at.as_ref().map_or(0, |(_, at)| at.line);
        writeln!(
            printed,
            "{} {} :{line}",
            finding.id(),
            finding.subject.as_deref().unwrap_or("--")
        )
        .expect("written to a string");
    }
    for later in ["ingress", "login", "mail_submission", "https://"] {
        assert!(!printed.contains(later), "{later}:\n{printed}");
    }
    atomos_testkit::golden::held(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/workloads/shown.txt"),
        printed,
    );
}

/// Technique: equivalence partitioning: a workload's name with a hyphen.
/// Oracle: DAS-100 and `atomos-db`, which names the same roles of
/// `my-shop` by the one derivation (`atomos_database_terms::role`):
/// what the configuration derives is what the preparation grants.
#[test]
fn a_hyphenated_workload_s_roles_are_the_ones_atomos_db_names() {
    let source = shop_with_mailer().replace(
        "  - name: shop\n    image:",
        "  - name: my-shop\n    image:",
    );
    let project = taken_as_valid(&source);
    let shown = shown::of(&project, atomos_config::project::FILE, &[]).expect("shown");
    let role = |of| atomos_database_terms::role("my-shop", of);
    let lines: Vec<String> = shown.said.iter().map(ToString::to_string).collect();
    let instance = format!(
        "role {}, role {}, role {}",
        role("owner"),
        role("migrator"),
        role("runtime")
    );
    let credential = format!("for each of {}, {}", role("migrator"), role("runtime"));
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("workload my-shop ") && line.contains(&instance)),
        "{lines:#?}"
    );
    assert!(
        lines.iter().any(|line| line.contains(&credential)),
        "{lines:#?}"
    );
    assert_eq!(role("migrator"), "my_shop_migrator");
}

/// Technique: equivalence partitioning. Oracle: decision 0100 -- every
/// line said of what the project writes names the line it follows from,
/// but the sums per machine, which follow from several, and what rests on
/// nothing written, which says so (rules.md, D5; decision 0084).
#[test]
fn every_line_said_names_the_line_it_follows_from() {
    let project = taken_as_valid(&shop_with_mailer());
    let shown = shown::of(&project, atomos_config::project::FILE, &[]).expect("shown");
    for said in &shown.said {
        let summed = said.subject.starts_with("machine ") || said.subject == "the scheduler";
        let spread = said.said.starts_with("spread by the scheduler")
            || said.said.starts_with("across the object storage");
        let unwritten = said.said.starts_with("none:") || said.said.contains("absent");
        assert!(
            summed || spread || unwritten || said.from.is_some(),
            "{said}"
        );
    }
}

/// Technique: equivalence partitioning. Oracle: a project of no workload
/// and no entry prints nothing of them.
#[test]
fn a_project_without_workloads_prints_nothing_of_them() {
    let project = taken_as_valid(&project_of_machines(1, ""));
    let shown = shown::of(&project, atomos_config::project::FILE, &[]).expect("shown");
    assert!(shown.said.is_empty() && shown.findings.is_empty());
}

/// What `source` has said of it, each line as `validate` prints it.
fn said_lines(source: &str) -> Vec<String> {
    let project = taken_as_valid(source);
    shown::of(&project, atomos_config::project::FILE, &[])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .said
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// Technique: equivalence partitioning, a project whose choices are not
/// yet written. Oracle: decision 0100 -- what is not written is said to be
/// so, never guessed: copies and placements not written, no memory summed
/// for what writes none; a use restored together is said as such
/// (per-service restore §4.2).
#[test]
fn what_is_not_yet_chosen_is_said_as_not_written() {
    let lines = said_lines(&project_of_machines(
        2,
        &format!(
            "database_clusters:
  - name: shop-db
    databases:
      - name: shop
key_value_stores:
  - name: queue
    evicting: false
volumes:
  - name: files
workloads:
  - name: shop
    image: {IMAGE}
    database: shop
    migrations: {{ at_start: true }}
    key_value_stores: [queue]
    uses:
      - workload: indexer
        restore: together
  - name: indexer
    image: {IMAGE}
    memory: 64MiB
    mounts:
      - volume: files
        path: /srv/files
"
        ),
    ));
    let has = |text: &str| lines.iter().any(|line| line.contains(text));
    assert!(has("workload shop  runs  copies not written"), "{lines:#?}");
    assert!(
        has("database cluster shop-db  placement  not written"),
        "{lines:#?}"
    );
    assert!(has("restored together with indexer"), "{lines:#?}");
    assert!(
        !lines
            .iter()
            .any(|line| line.contains("shop-db") && line.contains("asked for")),
        "{lines:#?}"
    );
}

/// Technique: equivalence partitioning, a project whose every workload
/// stands with its data. Oracle: Q-505 -- memory is summed per machine,
/// and nothing is said of the scheduler where nothing is spread.
#[test]
fn nothing_spread_says_nothing_of_the_scheduler() {
    let lines = said_lines(&project_of_machines(
        1,
        &format!(
            "volumes:
  - name: files
workloads:
  - name: indexer
    image: {IMAGE}
    memory: 64MiB
    mounts:
      - volume: files
        path: /srv/files
"
        ),
    ));
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("machine alpha  memory  64MiB asked for by indexer")),
        "{lines:#?}"
    );
    assert!(
        !lines.iter().any(|line| line.starts_with("the scheduler")),
        "{lines:#?}"
    );
}

/// Technique: equivalence partitioning of the entries -- a cluster with a
/// database, a volume a workload mounts, a store that evicts. Oracle:
/// decision 0097 as amended 2026-12-25 and the brief's "`validate` prints
/// the destructive change": each entry says at its line what the version
/// keeps of it and that taking it out is a deletion the velocity brake
/// counts; a store that evicts says it keeps nothing.
#[test]
fn every_entry_says_what_the_version_keeps_of_it() {
    let lines = said_lines(&project_of_machines(
        1,
        &format!(
            "database_clusters:
  - name: shop-db
    memory: 1GiB
    databases:
      - name: shop
key_value_stores:
  - name: cache
    memory: 64MiB
    evicting: true
volumes:
  - name: files
workloads:
  - name: shop
    image: {IMAGE}
    minimum_replicas: 2
    maximum_replicas: 2
    memory: 64MiB
    database: shop
    migrations: {{ command: [/app/migrate] }}
    key_value_stores: [cache]
  - name: indexer
    image: {IMAGE}
    memory: 64MiB
    mounts:
      - volume: files
        path: /srv/files
"
        ),
    ));
    let has = |text: &str| lines.iter().any(|line| line.contains(text));
    let counted = "by the version; taking it out is a deletion the velocity brake counts \
                   (decision 0097)";
    for said in [
        format!(
            "database cluster shop-db  kept  database_cluster shop-db, database shop-db/shop {counted}"
        ),
        format!("volume files  kept  volume files, mount indexer/files {counted}"),
        "key-value store cache  kept  nothing: a store that evicts keeps nothing, and taking it \
         out loses nothing"
            .to_owned(),
    ] {
        assert!(has(&said), "{said}\n{lines:#?}");
    }
}

/// Technique: equivalence partitioning of the copies -- following the
/// load, fixed, once with a volume. Oracle: decision 0431 and decision
/// 0100 ("derived, and printed with the line it follows from"): a workload
/// whose most copies are more than its fewest is said to run between the
/// two by its processor and memory use, at the line of its most, and to be
/// given its autoscaler; one of equal bounds runs that many, at the line
/// of its fewest, its autoscaler holding the count; and the scheduler's
/// memory is summed at the most copies.
#[test]
fn a_workload_whose_load_decides_its_copies_is_said_to_run_between_its_bounds() {
    let source = shop_with_mailer();
    let lines = said_lines(&source);
    let has = |text: &str| lines.iter().any(|line| line.contains(text));
    let runs = format!(
        "workload mailer  runs  2 to 4 copies, as their processor and memory use ask, never more \
         than the machines carry beside what each keeps for itself (decision 0431) (:{})",
        line_of(&source, "maximum_replicas: 4")
    );
    assert!(has(&runs), "{runs}\n{lines:#?}");
    assert!(
        has("HorizontalPodAutoscaler workload-mailer/mailer"),
        "{lines:#?}"
    );
    // Four copies of 128MiB at the most, and the cache's 256MiB.
    assert!(
        has("the scheduler  memory  768MiB at the most copies"),
        "{lines:#?}"
    );
    let fixed = source.replace("maximum_replicas: 4", "maximum_replicas: 2");
    let lines = said_lines(&fixed);
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("the scheduler  memory  512MiB at the most copies")),
        "{lines:#?}"
    );
    let runs = format!(
        "workload mailer  runs  2 copies (:{})",
        line_of(&fixed, "minimum_replicas: 2")
    );
    assert!(lines.contains(&runs), "{runs}\n{lines:#?}");
    // Its objects the namespace, the Deployment, the autoscaler and the
    // disruption budget.
    assert!(
        lines.iter().any(|line| line.starts_with(
            "workload mailer  objects  Namespace workload-mailer, Deployment \
             workload-mailer/mailer, HorizontalPodAutoscaler workload-mailer/mailer, \
             PodDisruptionBudget workload-mailer/mailer; its image"
        )),
        "{lines:#?}"
    );
}

/// The machine `name` as a member of a site's cluster, told of it as the
/// project assembles it.
fn cluster_member(name: &str) -> atomos_config::schema::Config {
    let mut member = atomos_config::recommended::alone(&format!("{name}.atomos.yaml"), name, "")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    member.cluster = Some(atomos_config::project::Cluster {
        name: "berlin".to_owned(),
        network: "lan".to_owned(),
        network_at: None,
        members: Vec::new(),
        founded: false,
        founded_at: None,
        address: String::new(),
        entered: atomos_config::error::Location { line: 1, column: 1 },
        members_at: None,
        objects: String::new(),
        secrets: Vec::new(),
        generations: atomos_config::workload::projection::Generations::new(),
        local_images: Vec::new(),
    });
    member
}

/// Technique: equivalence partitioning. Oracle: roadmap M5.288 -- a line
/// for each member on which something stands, placed on it or its part of
/// what the scheduler spreads, with the size that holds it and the size
/// that holds it twice; none for a member with nothing.
#[test]
fn each_member_on_which_something_stands_is_said_the_size_that_holds_it() {
    use atomos_config::requirements::{DATABASE_POD_TASKS, Standing, member_holding};
    let (one, two) = (cluster_member("node1"), cluster_member("node2"));
    let members = [("node1", &one), ("node2", &two)];
    let database = Standing {
        memory: 1 << 30,
        tasks: DATABASE_POD_TASKS,
    };
    let mut asked = shown::Asked::default();
    asked.placed.insert("node1".to_owned(), database);
    let said = shown::sizes(&asked, &members);
    assert_eq!(said.len(), 1, "{said:#?}");
    let size = |bytes: Option<u64>| format!("{} GiB", bytes.expect("a size") >> 30);
    assert_eq!(
        said[0].to_string(),
        format!(
            "machine node1  size  holds what stands on it from {}; comfortable from {} (estimated)",
            size(member_holding(&one, database, 1)),
            size(member_holding(&one, database, 2)),
        )
    );
    // What the scheduler spreads is shared among the members: each is
    // said, the one with the database at its sum.
    asked.spread.memory = 2 << 30;
    let said = shown::sizes(&asked, &members);
    let spread = Standing {
        memory: 1 << 30,
        tasks: 0,
    };
    let both = Standing {
        memory: 2 << 30,
        tasks: DATABASE_POD_TASKS,
    };
    assert_eq!(
        said.iter().map(ToString::to_string).collect::<Vec<_>>(),
        [
            format!(
                "machine node1  size  holds what stands on it from {}; comfortable from {} (estimated)",
                size(member_holding(&one, both, 1)),
                size(member_holding(&one, both, 2)),
            ),
            format!(
                "machine node2  size  holds what stands on it from {}; comfortable from {} (estimated)",
                size(member_holding(&two, spread, 1)),
                size(member_holding(&two, spread, 2)),
            ),
        ]
    );
    // What no machine up to a tebibyte holds is said so.
    asked.placed.insert(
        "node2".to_owned(),
        Standing {
            memory: 4 << 40,
            tasks: 0,
        },
    );
    let said = shown::sizes(&asked, &members);
    assert!(
        said[1]
            .said
            .ends_with("from more than 1 TiB; comfortable from more than 1 TiB (estimated)"),
        "{said:#?}"
    );
    // Machines that are no member are not said.
    assert_eq!(
        shown::sizes(&asked, &[])
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        Vec::<String>::new()
    );
}

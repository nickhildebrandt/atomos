// SPDX-License-Identifier: Apache-2.0

//! The choices of the entries and the workloads, each where it applies
//! (decision 0100, D7): every one missing refused at once, each with the
//! line to copy, after which line, what atomos recommends and the command
//! that will write it; the lines pasted where they say are a project that
//! has none missing.

use atomos_config::choices::{AMOUNT, COUNT, Missing};
use atomos_config::workload::choices::gathered;

use super::{IMAGE, project_of_machines, taken_as_valid};

/// What `source` leaves missing of its entries' and workloads' choices.
fn choices_missing(source: &str) -> Vec<Missing> {
    let project = taken_as_valid(source);
    let mut missing = Vec::new();
    gathered(&project, atomos_config::project::FILE, &[], &mut missing)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    missing
}

/// `source` with every line `missing` proposes pasted after the line it
/// names, as a person copying the refusal would, a count or a size it asks
/// for written in.
fn proposals_pasted(source: &str, missing: &[Missing]) -> String {
    let mut lines: Vec<String> = source.lines().map(str::to_owned).collect();
    let mut by: Vec<&Missing> = missing.iter().collect();
    // The last first, so that the lines before stay where they are; two
    // after one line in the order they are said.
    by.sort_by_key(|missing| std::cmp::Reverse(missing.after));
    let mut grouped: Vec<(u64, Vec<&str>)> = Vec::new();
    for missing in by {
        match grouped.last_mut() {
            Some((after, texts)) if *after == missing.after => texts.insert(0, &missing.text),
            _ => grouped.push((missing.after, vec![&missing.text])),
        }
    }
    for (after, texts) in grouped {
        let at = usize::try_from(after).expect("a line").min(lines.len());
        let added: Vec<String> = texts
            .iter()
            .map(|text| text.replace(COUNT, "12").replace(AMOUNT, "256MiB"))
            .collect();
        lines.splice(at..at, added);
    }
    lines.join("\n") + "\n"
}

/// Every entry and workload with none of its choices written, on two
/// machines that hold data: where every choice applies.
fn unchosen() -> String {
    project_of_machines(
        2,
        &format!(
            "database_clusters:
  - name: shop-db
    databases:
      - name: shop
      - name: reports
key_value_stores:
  - name: shop-queue
    evicting: false
volumes:
  - name: shop-uploads
workloads:
  - name: shop
    image: {IMAGE}
    database: shop
    migrations: {{ command: [/app/migrate] }}
    key_value_stores: [shop-queue]
    uses:
      - workload: indexer
  - name: indexer
    image: {IMAGE}
    mounts:
      - volume: shop-uploads
        path: /srv/uploads
    database: reports
    migrations: {{ at_start: true }}
"
        ),
    )
}

/// Technique: equivalence partitioning, every choice of the core missing
/// where it applies. Oracle: the table of `workload::choices` (decision
/// 0100's classes per the study's §4.3) -- each named once, in the order
/// the file writes them, each with its line, its command and why.
#[test]
fn every_choice_missing_is_refused_at_once_where_it_applies() {
    let missing = choices_missing(&unchosen());
    let fields: Vec<&str> = missing
        .iter()
        .map(|missing| missing.field.as_str())
        .collect();
    assert_eq!(
        fields,
        [
            "database_clusters.machines",
            "database_clusters.memory",
            "database_clusters.databases.connection_limit",
            "database_clusters.databases.connection_limit",
            "key_value_stores.memory",
            "key_value_stores.machines",
            "volumes.machines",
            "workloads.minimum_replicas",
            "workloads.maximum_replicas",
            "workloads.memory",
            "workloads.uses.restore",
            "workloads.memory",
        ]
    );
    for missing in &missing {
        assert!(
            missing.why.split_whitespace().count() > 5,
            "{}",
            missing.field
        );
        assert!(
            missing.command.starts_with("atomos project set "),
            "{}",
            missing.command
        );
    }
    // The store and the volume are recommended where the workload's other
    // local entry stands, each of them on the first machine.
    let queue = &missing[5];
    assert_eq!(queue.recommended.as_deref(), Some("alpha"));
    assert_eq!(missing[6].recommended.as_deref(), Some("alpha"));
    // The cluster on two machines.
    assert_eq!(missing[0].recommended.as_deref(), Some("alpha, beta"));
}

/// Technique: round trip. Oracle: the refusal itself -- its lines, pasted
/// where it says, leave no choice missing and are a project the rules take.
#[test]
fn the_lines_proposed_pasted_are_a_project_with_none_missing() {
    let source = unchosen();
    let missing = choices_missing(&source);
    let written = proposals_pasted(&source, &missing);
    assert!(choices_missing(&written).is_empty(), "{written}");
}

/// Technique: equivalence partitioning, where a choice does not apply.
/// Oracle: §4.3 -- a placement with one machine, the copies beside a mount,
/// a connection limit in a cluster of one database and `restore` between
/// workloads of which one keeps nothing are no choices, and none is asked.
#[test]
fn no_choice_is_asked_where_it_does_not_apply() {
    let source = project_of_machines(
        1,
        &format!(
            "database_clusters:
  - name: db
    memory: 1GiB
    databases:
      - name: shop
volumes:
  - name: files
workloads:
  - name: shop
    image: {IMAGE}
    memory: 256MiB
    database: shop
    migrations: {{ at_start: true }}
    mounts:
      - volume: files
        path: /srv/files
    uses:
      - workload: web
  - name: web
    image: {IMAGE}
    memory: 64MiB
    minimum_replicas: 2
    maximum_replicas: 2
"
        ),
    );
    assert!(
        choices_missing(&source).is_empty(),
        "{:?}",
        choices_missing(&source)
    );
}

/// Technique: equivalence partitioning. Oracle: a project of no workload
/// and no entry is asked nothing of them.
#[test]
fn a_project_without_workloads_is_asked_nothing_of_them() {
    assert_eq!(
        choices_missing(&project_of_machines(2, "")),
        Vec::<Missing>::new()
    );
}

/// Technique: boundary value -- a written most below the two copies
/// recommended at the fewest, at them, and above. Oracle: decision 0431's
/// contradiction of the two lines: the fewest recommended is never above
/// the most written -- one where the most is one, two otherwise -- so the
/// line proposed, taken, is a project the rules take.
#[test]
fn the_fewest_recommended_is_never_above_the_most_written() {
    use atomos_config::workload::choices::MINIMUM_REPLICAS;

    for (most, least) in [
        (1, 1),
        (MINIMUM_REPLICAS, MINIMUM_REPLICAS),
        (MINIMUM_REPLICAS + 3, MINIMUM_REPLICAS),
    ] {
        let source = project_of_machines(
            1,
            &format!(
                "workloads:\n  - name: web\n    image: {IMAGE}\n    maximum_replicas: {most}\n    \
                 memory: 64MiB\n"
            ),
        );
        let missing = choices_missing(&source);
        let [fewest] = missing.as_slice() else {
            panic!("{most}: {missing:#?}");
        };
        assert_eq!(fewest.field, "workloads.minimum_replicas");
        assert_eq!(fewest.recommended, Some(least.to_string()), "{most}");
        assert_eq!(
            fewest.text.trim_start(),
            format!("minimum_replicas: {least}  # the fewest copies that run")
        );
        let mut project = taken_as_valid(&source);
        atomos_config::recommended::fill(&mut project, atomos_config::project::FILE, &mut [])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            project.workloads[0]
                .minimum_replicas
                .as_ref()
                .map(|replicas| replicas.value),
            Some(least),
            "{most}"
        );
        let taken = source.replace(
            &format!("    maximum_replicas: {most}\n"),
            &format!("    minimum_replicas: {least}\n    maximum_replicas: {most}\n"),
        );
        assert_eq!(choices_missing(&taken), Vec::<Missing>::new(), "{most}");
    }
}

/// Technique: boundary value -- a written fewest above the most the helper
/// fills. Oracle: decision 0431's contradiction of the two lines: the most
/// filled is never below the fewest written, so a filled project is never
/// refused for it; the fewest at or below it, the most filled is
/// `FILLED_MAXIMUM_REPLICAS`.
#[test]
fn the_most_filled_is_never_below_the_fewest_written() {
    use atomos_config::recommended::FILLED_MAXIMUM_REPLICAS;

    for (least, most) in [
        (FILLED_MAXIMUM_REPLICAS + 2, FILLED_MAXIMUM_REPLICAS + 2),
        (FILLED_MAXIMUM_REPLICAS, FILLED_MAXIMUM_REPLICAS),
        (1, FILLED_MAXIMUM_REPLICAS),
    ] {
        let mut project = taken_as_valid(&project_of_machines(
            1,
            &format!(
                "workloads:\n  - name: web\n    image: {IMAGE}\n    minimum_replicas: {least}\n    \
                 memory: 64MiB\n"
            ),
        ));
        atomos_config::recommended::fill(&mut project, atomos_config::project::FILE, &mut [])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            project.workloads[0]
                .maximum_replicas
                .as_ref()
                .map(|replicas| replicas.value),
            Some(most),
            "{least}"
        );
    }
}

/// Technique: state transition, a project of every choice missing filled as
/// recommended. Oracle: the recommendations the refusal names (decision
/// 0100, D2) -- every missing choice written, each as the value it names,
/// and nothing left missing afterwards.
#[test]
fn the_recommendations_filled_in_leave_nothing_missing() {
    use atomos_config::recommended::{FILLED_CONNECTIONS, FILLED_MAXIMUM_REPLICAS, FILLED_MEMORY};
    use atomos_config::schema::workloads::Restore;
    use atomos_config::workload::choices::{CLUSTER_MEMORY, MINIMUM_REPLICAS, STORE_MEMORY};

    let mut project = taken_as_valid(&unchosen());
    atomos_config::recommended::fill(&mut project, atomos_config::project::FILE, &mut [])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut missing = Vec::new();
    gathered(&project, atomos_config::project::FILE, &[], &mut missing)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(missing, Vec::<Missing>::new());

    let bytes = |size: Option<&atomos_yaml::Spanned<atomos_config::schema::units::Size>>| {
        size.map(|size| size.value.bytes())
    };
    let names = |machines: Option<&atomos_yaml::Spanned<Vec<atomos_yaml::Spanned<String>>>>| {
        machines.map(|machines| {
            machines
                .value
                .iter()
                .map(|name| name.value.clone())
                .collect::<Vec<_>>()
        })
    };
    let cluster = &project.database_clusters[0];
    assert_eq!(
        names(cluster.machines.as_ref()),
        Some(vec!["alpha".to_owned(), "beta".to_owned()])
    );
    assert_eq!(bytes(cluster.memory.as_ref()), Some(CLUSTER_MEMORY.get()));
    for database in &cluster.databases.value {
        assert_eq!(
            database.connection_limit.as_ref().map(|limit| limit.value),
            Some(FILLED_CONNECTIONS)
        );
    }
    let store = &project.key_value_stores[0];
    assert_eq!(bytes(store.memory.as_ref()), Some(STORE_MEMORY.get()));
    assert_eq!(
        names(store.machines.as_ref()),
        Some(vec!["alpha".to_owned()])
    );
    assert_eq!(
        names(project.volumes[0].machines.as_ref()),
        Some(vec!["alpha".to_owned()])
    );
    let shop = &project.workloads[0];
    assert_eq!(
        shop.minimum_replicas
            .as_ref()
            .map(|replicas| replicas.value),
        Some(MINIMUM_REPLICAS)
    );
    assert_eq!(
        shop.maximum_replicas
            .as_ref()
            .map(|replicas| replicas.value),
        Some(FILLED_MAXIMUM_REPLICAS)
    );
    // The one that mounts a volume is asked neither: it runs once.
    assert!(
        project.workloads[1].minimum_replicas.is_none()
            && project.workloads[1].maximum_replicas.is_none()
    );
    assert_eq!(bytes(shop.memory.as_ref()), Some(FILLED_MEMORY.get()));
    assert_eq!(
        shop.uses[0].restore.as_ref().map(|restore| restore.value),
        Some(Restore::Together)
    );
    assert_eq!(
        bytes(project.workloads[1].memory.as_ref()),
        Some(FILLED_MEMORY.get())
    );
}

/// Technique: equivalence partitioning, a workload's local entry written
/// and another not. Oracle: §4.3 and placement's rule -- a workload's local
/// entries share one placement, so the one not written is recommended on
/// the machine of the one written, not on the first machine.
#[test]
fn an_entry_is_recommended_where_its_workload_s_other_local_entry_stands() {
    let source = project_of_machines(
        3,
        &format!(
            "key_value_stores:
  - name: queue
    memory: 64MiB
    evicting: false
volumes:
  - name: files
    machines: [beta]
workloads:
  - name: shop
    image: {IMAGE}
    memory: 256MiB
    key_value_stores: [queue]
    mounts:
      - volume: files
        path: /srv/files
"
        ),
    );
    let missing = choices_missing(&source);
    let fields: Vec<&str> = missing
        .iter()
        .map(|missing| missing.field.as_str())
        .collect();
    assert_eq!(fields, ["key_value_stores.machines"]);
    assert_eq!(missing[0].recommended.as_deref(), Some("beta"));
}

/// Technique: equivalence partitioning of the missing choices, those atomos
/// recommends and those nothing recommends. Oracle: decision 0100 (D2) --
/// where nothing recommends a choice, the refusal proposes no value, and
/// what fills it is the tests' helper's alone: the fill a refusal carries
/// names the place, never an amount.
#[test]
fn a_choice_nothing_recommends_carries_no_value() {
    use atomos_config::choices::Fill;
    use atomos_config::workload::choices::Fill as Chosen;

    let missing = choices_missing(&unchosen());
    let unrecommended: Vec<&Fill> = missing
        .iter()
        .filter(|missing| missing.recommended.is_none())
        .map(|missing| &missing.fill)
        .collect();
    assert_eq!(
        unrecommended,
        [
            &Fill::Platform(Chosen::ConnectionLimit(0, 0)),
            &Fill::Platform(Chosen::ConnectionLimit(0, 1)),
            &Fill::Platform(Chosen::MaximumReplicas(0)),
            &Fill::Platform(Chosen::WorkloadMemory(0)),
            &Fill::Platform(Chosen::WorkloadMemory(1)),
        ]
    );
}

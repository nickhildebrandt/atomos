// SPDX-License-Identifier: Apache-2.0

//! What k3s is given of the workloads (roadmap M5.87, part 2): the objects
//! derived from each workload's value alone (Q-396: no manifest is written
//! by hand and none passes through), the plane's own state a consequence of
//! the plane (research `platform-services.md` §3.3, §12.3 item 2), and the
//! entries a version keeps, whose removal the velocity brake counts (§4.1
//! item 2, decision 0097).

use std::fmt::Write as _;
use std::path::Path;

use atomos_brake::kept::{Entry, Kept, Kind};
use atomos_config::project::Project;
use atomos_config::workload::objects::{self, NAMESPACED_NAME, Object};
use atomos_config::workload::placement::Placement;
use atomos_config::workload::{Constructed, Context, Declared, Platform, Trust, kept};
use proptest::prelude::*;

use super::{IMAGE, line_of, platform, project_of_machines, refusal_of_project, taken_as_valid};

/// No entry's generation known: the projection of no workload here, nor
/// in the disruption tests.
pub(super) static NONE: atomos_config::workload::projection::Generations =
    atomos_config::workload::projection::Generations::new();

/// A shop and its search, each with what its objects carry: copies, memory,
/// a program; the shop with a database and a bucket, the search with
/// neither.
fn shop_and_search(order: [&str; 2]) -> String {
    let shop = format!(
        "  - name: shop\n    image: {IMAGE}\n    minimum_replicas: 2\n    maximum_replicas: 6\n    memory: 512MiB\n    \
         command: [/app/bin/serve, --port, '8080']\n    database: shop\n    migrations: {{ \
         command: [/app/bin/migrate] }}\n    buckets: [shop-media]\n"
    );
    let search = format!(
        "  - name: search\n    image: {IMAGE}\n    minimum_replicas: 1\n    maximum_replicas: 1\n    memory: 1GiB\n"
    );
    let workloads: String = order
        .iter()
        .map(|name| {
            if *name == "shop" {
                shop.as_str()
            } else {
                search.as_str()
            }
        })
        .collect();
    project_of_machines(
        1,
        &format!(
            "database_clusters:\n  - name: shop-db\n    memory: 1GiB\n    databases:\n      - \
             name: shop\nbuckets:\n  - name: shop-media\nworkloads:\n{workloads}"
        ),
    )
}

/// The one file `project`'s workloads' objects are given in.
fn objects_file_of(project: &Project) -> String {
    objects::file(&objects::all(&platform(project), &NONE).expect("derived"))
}

/// Technique: golden comparison. Oracle: the copy reviewed when it was
/// blessed (`ATOMOS_BLESS=1`): per workload a namespace of its own,
/// `workload-<name>`, and a Deployment with its image as written and never
/// pulled (decision 0148: nothing is pulled), its copies, its memory as
/// request and limit (§4.3), its program, and its pod what the restricted
/// standard admits (decision 0148) -- and nothing of an entry, whose
/// providers are not built.
#[test]
fn the_objects_of_the_workloads_are_the_golden_copy() {
    let project = taken_as_valid(&shop_and_search(["shop", "search"]));
    let file = objects_file_of(&project);
    for (expected, why) in [
        ("\"imagePullPolicy\": \"Never\"", "nothing is pulled"),
        ("\"allowPrivilegeEscalation\": false", "restricted"),
        ("\"runAsNonRoot\": true", "restricted"),
        ("\"RuntimeDefault\"", "restricted"),
        ("\"ALL\"", "restricted"),
        ("\"automountServiceAccountToken\": false", "no token"),
        ("\"memory\": \"536870912\"", "512MiB, request and limit"),
        ("\"/app/bin/serve\"", "its program"),
        ("\"namespace\": \"workload-shop\"", "its own namespace"),
    ] {
        assert!(file.contains(expected), "{why}: {expected}\n{file}");
    }
    // Each workload's namespace, Deployment, autoscaler and disruption
    // budget (roadmap M5.12); the shop's copies follow its load, the
    // search's are fixed.
    let kinds: Vec<String> = file
        .split("---\n")
        .filter(|document| !document.is_empty())
        .map(|document| {
            let read: atomos_json::Value = atomos_json::from_str(document).expect("JSON");
            read.pointer("/kind")
                .and_then(atomos_json::Value::as_str)
                .unwrap_or_default()
                .to_owned()
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "Namespace",
            "Deployment",
            "HorizontalPodAutoscaler",
            "PodDisruptionBudget",
            "Namespace",
            "Deployment",
            "HorizontalPodAutoscaler",
            "PodDisruptionBudget"
        ]
    );
    for absent in [
        "PersistentVolumeClaim",
        "Cluster\"",
        "shop-media",
        "shop-db",
    ] {
        assert!(!file.contains(absent), "{absent}:\n{file}");
    }
    atomos_testkit::golden::held(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/workloads/objects.txt"),
        file,
    );
}

/// The objects of `project`'s workload `name`, as JSON, by kind.
fn objects_of(project: &Project, name: &str) -> Vec<(String, atomos_json::Value)> {
    let platform = platform(project);
    let running = platform
        .workload(name)
        .unwrap_or_else(|| panic!("no workload {name}"));
    objects::of(running, &NONE)
        .expect("derived")
        .iter()
        .map(|object| {
            (
                object.kind().to_owned(),
                atomos_json::to_value(object).expect("JSON"),
            )
        })
        .collect()
}

/// Technique: equivalence partitioning of the bounds -- the most above the
/// fewest, and equal. Oracle: decision 0431 and Kubernetes' API reference
/// of `autoscaling/v2` -- a workload whose load decides its copies is given
/// a `HorizontalPodAutoscaler` of its Deployment, in its own namespace,
/// between the two bounds as written, by its copies' processor time as an
/// amount (a copy asks for none) and their memory as a share of what each
/// asks for, its Deployment saying no count of its own (the autoscaler's
/// is the one count, which the applier never sets back); one of a fixed
/// count is given the same autoscaler, its fewest its most.
#[test]
fn a_workload_whose_load_decides_its_copies_is_given_an_autoscaler_within_its_bounds() {
    let project = taken_as_valid(&shop_and_search(["shop", "search"]));
    let shop = objects_of(&project, "shop");
    let kinds: Vec<&str> = shop.iter().map(|(kind, _)| kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "Namespace",
            "Deployment",
            "HorizontalPodAutoscaler",
            "PodDisruptionBudget"
        ]
    );
    let autoscaler = &shop[2].1;
    assert_eq!(
        autoscaler.pointer("/apiVersion"),
        Some(&atomos_json::json!("autoscaling/v2"))
    );
    assert_eq!(
        autoscaler.pointer("/metadata"),
        shop[1].1.pointer("/metadata"),
        "named, placed and labelled as its Deployment"
    );
    assert_eq!(
        autoscaler.pointer("/spec/scaleTargetRef"),
        Some(&atomos_json::json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "name": "shop",
        }))
    );
    assert_eq!(
        (
            autoscaler.pointer("/spec/minReplicas"),
            autoscaler.pointer("/spec/maxReplicas")
        ),
        (Some(&atomos_json::json!(2)), Some(&atomos_json::json!(6)))
    );
    assert_eq!(
        autoscaler.pointer("/spec/metrics"),
        Some(&atomos_json::json!([
            {
                "type": "Resource",
                "resource": {
                    "name": "cpu",
                    "target": { "type": "AverageValue", "averageValue": "600m" },
                },
            },
            {
                "type": "Resource",
                "resource": {
                    "name": "memory",
                    "target": { "type": "Utilization", "averageUtilization": 80 },
                },
            },
        ]))
    );
    let search = objects_of(&project, "search");
    let kinds: Vec<&str> = search.iter().map(|(kind, _)| kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "Namespace",
            "Deployment",
            "HorizontalPodAutoscaler",
            "PodDisruptionBudget"
        ]
    );
    assert_eq!(
        (
            search[2].1.pointer("/spec/minReplicas"),
            search[2].1.pointer("/spec/maxReplicas")
        ),
        (Some(&atomos_json::json!(1)), Some(&atomos_json::json!(1)))
    );
}

/// Technique: state transition -- a fixed count, then the same workload
/// let follow its load, then fixed again. Oracle: decision 0431 point 3
/// and Kubernetes' guide to moving a Deployment under an autoscaler: an
/// apply against the record of what it laid before sets a count it laid
/// then and lays no more to the default, one copy. So the Deployment is the
/// same object in each state, byte for byte, and only the autoscaler's
/// most changes: no apply between them touches the copies running.
#[test]
fn a_fixed_count_that_comes_to_follow_its_load_keeps_its_copies() {
    let fixed = taken_as_valid(&shop_and_search(["shop", "search"]).replace(
        "minimum_replicas: 2\n    maximum_replicas: 6",
        "minimum_replicas: 4\n    maximum_replicas: 4",
    ));
    let following = taken_as_valid(&shop_and_search(["shop", "search"]).replace(
        "minimum_replicas: 2\n    maximum_replicas: 6",
        "minimum_replicas: 4\n    maximum_replicas: 8",
    ));
    let before = objects_of(&fixed, "shop");
    let after = objects_of(&following, "shop");
    assert_eq!(before[..2], after[..2], "the namespace and the Deployment");
    let bounds = |objects: &[(String, atomos_json::Value)]| {
        (
            objects[2].1.pointer("/spec/minReplicas").cloned(),
            objects[2].1.pointer("/spec/maxReplicas").cloned(),
        )
    };
    assert_eq!(
        bounds(&before),
        (Some(atomos_json::json!(4)), Some(atomos_json::json!(4)))
    );
    assert_eq!(
        bounds(&after),
        (Some(atomos_json::json!(4)), Some(atomos_json::json!(8)))
    );
}

/// Technique: equivalence partitioning of the two directions. Oracle:
/// decision 0431's "no flapping" and Kubernetes' API reference of the
/// autoscaler's `behavior` -- copies are given back more slowly than they
/// are added: the window going down is longer than going up, each the
/// highest or lowest recommendation in it as Kubernetes weighs them, and a
/// minute gives back at most half the copies, where a period going up may
/// double them.
#[test]
fn copies_are_given_back_more_slowly_than_they_are_added() {
    let project = taken_as_valid(&shop_and_search(["shop", "search"]));
    let shop = objects_of(&project, "shop");
    let behaviour = shop[2].1.pointer("/spec/behavior").expect("a behaviour");
    let seconds = |path: &str| {
        behaviour
            .pointer(path)
            .and_then(atomos_json::Value::as_u64)
            .unwrap_or_else(|| panic!("{path}: {behaviour}"))
    };
    assert!(
        seconds("/scaleDown/stabilizationWindowSeconds")
            > seconds("/scaleUp/stabilizationWindowSeconds"),
        "{behaviour}"
    );
    assert_eq!(seconds("/scaleDown/stabilizationWindowSeconds"), 300);
    assert_eq!(
        behaviour.pointer("/scaleDown/policies"),
        Some(&atomos_json::json!([
            { "type": "Percent", "value": 50, "periodSeconds": 60 },
        ]))
    );
    assert_eq!(
        behaviour.pointer("/scaleUp/policies"),
        Some(&atomos_json::json!([
            { "type": "Percent", "value": 100, "periodSeconds": 15 },
            { "type": "Pods", "value": 4, "periodSeconds": 15 },
        ]))
    );
    for direction in ["scaleUp", "scaleDown"] {
        assert_eq!(
            behaviour.pointer(&format!("/{direction}/selectPolicy")),
            Some(&atomos_json::json!("Max"))
        );
    }
}

/// Technique: metamorphic. Oracle: Q-396 and the derivation's one input --
/// the objects are a function of the workloads' values: derived twice, the
/// same bytes; the workloads written in another order, the same bytes.
#[test]
fn the_objects_are_a_function_of_the_workloads_alone() {
    let one = taken_as_valid(&shop_and_search(["shop", "search"]));
    let other = taken_as_valid(&shop_and_search(["search", "shop"]));
    assert_eq!(objects_file_of(&one), objects_file_of(&one));
    assert_eq!(objects_file_of(&one), objects_file_of(&other));
}

/// Technique: state transition over a workload's life -- declared, given,
/// removed -- against its entries'. Oracle: §4.1 item 2, "state outlives
/// its workload by construction": a workload taken out leaves its objects
/// out of the file and every entry kept; renamed, it keeps every entry; an
/// entry taken out is the one thing a version no longer keeps, which the
/// velocity brake counts.
#[test]
fn a_workload_taken_out_takes_no_entry_and_an_entry_taken_out_is_one_kept_no_longer() {
    let declared = taken_as_valid(&shop_and_search(["shop", "search"]));
    let before = kept::of(&platform(&declared));
    assert_eq!(
        before,
        Kept::of([
            Entry {
                kind: Kind::DatabaseCluster,
                name: "shop-db".to_owned()
            },
            Entry {
                kind: Kind::Database,
                name: "shop-db/shop".to_owned()
            },
            Entry {
                kind: Kind::Bucket,
                name: "shop-media".to_owned()
            },
        ])
    );
    // The shop taken out: its objects go, every entry stays.
    let source = shop_and_search(["search", "search"]).replacen(
        &format!("  - name: search\n    image: {IMAGE}\n    minimum_replicas: 1\n    maximum_replicas: 1\n    memory: 1GiB\n"),
        "",
        1,
    );
    let without = taken_as_valid(&source);
    assert!(!objects_file_of(&without).contains("workload-shop"));
    assert_eq!(kept::of(&platform(&without)), before);
    // The search renamed: its objects are another's, every entry stays.
    let renamed = taken_as_valid(
        &shop_and_search(["shop", "search"]).replace("- name: search", "- name: finder"),
    );
    assert!(objects_file_of(&renamed).contains("workload-finder"));
    assert_eq!(kept::of(&platform(&renamed)), before);
    // The bucket taken out with the reference to it: the one entry kept no
    // longer.
    let fewer = taken_as_valid(
        &shop_and_search(["shop", "search"])
            .replace("buckets:\n  - name: shop-media\n", "")
            .replace("    buckets: [shop-media]\n", ""),
    );
    let after = kept::of(&platform(&fewer));
    let removed: Vec<&Entry> = before.removed_by(&after).collect();
    assert_eq!(
        removed,
        [&Entry {
            kind: Kind::Bucket,
            name: "shop-media".to_owned()
        }]
    );
}

/// Technique: state transition over the life of a workload that mounts a
/// volume -- declared, removed, renamed. Oracle: decision 0148 as amended
/// 2026-12-25 (the coordinator's ruling on the review's finding 1): until
/// the CSI driver retains a volume apart from the namespace of the workload
/// that claims it (roadmap M19.29), its mount is kept, so that taking the
/// workload out or renaming it is a deletion the velocity brake counts,
/// never a silent one -- and the volume itself stays kept either way.
#[test]
fn a_workload_that_mounts_a_volume_taken_out_or_renamed_is_counted() {
    let written = |name: &str| {
        project_of_machines(
            1,
            &format!(
                "volumes:\n  - name: search-index\nworkloads:\n  - name: {name}\n    image: \
                 {IMAGE}\n    memory: 1GiB\n    mounts:\n      - volume: search-index\n        \
                 path: /var/lib/search\n"
            ),
        )
    };
    let mounting = taken_as_valid(&written("search"));
    let before = kept::of(&platform(&mounting));
    assert_eq!(
        before.text(),
        "volume search-index\nmount search/search-index\n"
    );
    let mount = Entry {
        kind: Kind::Mount,
        name: "search/search-index".to_owned(),
    };
    // Taken out: the mount is the one entry kept no longer.
    let without = taken_as_valid(&project_of_machines(
        1,
        "volumes:\n  - name: search-index\n",
    ));
    let after = kept::of(&platform(&without));
    assert_eq!(before.removed_by(&after).collect::<Vec<_>>(), [&mount]);
    // Renamed: the same.
    let renamed = taken_as_valid(&written("finder"));
    let after = kept::of(&platform(&renamed));
    assert_eq!(before.removed_by(&after).collect::<Vec<_>>(), [&mount]);
    assert!(after.text().contains("volume search-index\n"));
}

/// Technique: equivalence partitioning of the stores. Oracle: §4.1 -- what
/// keeps data is kept; a store that evicts keeps nothing, and is no entry a
/// version keeps.
#[test]
fn a_store_that_evicts_is_no_entry_a_version_keeps() {
    let project = taken_as_valid(&project_of_machines(
        1,
        "key_value_stores:\n  - name: cache\n    memory: 64MiB\n    evicting: true\n  - name: \
         jobs\n    memory: 64MiB\n    evicting: false\nvolumes:\n  - name: files\n",
    ));
    let entries: Vec<String> = kept::of(&platform(&project))
        .entries()
        .map(ToString::to_string)
        .collect();
    assert_eq!(entries, ["key_value_store jobs", "volume files"]);
}

/// Technique: boundary value analysis at the namespace's label. Oracle:
/// RFC 1123's label of 63 characters at most, `workload-` and the name: a
/// name of [`NAMESPACED_NAME`] characters is taken, one more refused at its
/// line.
#[test]
fn a_name_is_as_long_as_its_namespace_allows_and_no_longer() {
    assert_eq!(NAMESPACED_NAME, 54);
    let with = |name: &str| {
        project_of_machines(
            1,
            &format!(
                "workloads:\n  - name: {name}\n    image: {IMAGE}\n    minimum_replicas: 1\n    maximum_replicas: 1\n    memory: 64MiB\n"
            ),
        )
    };
    let longest = "a".repeat(NAMESPACED_NAME);
    let project = taken_as_valid(&with(&longest));
    assert!(objects_file_of(&project).contains(&format!("workload-{longest}")));
    let source = with(&format!("{longest}a"));
    let refused = super::refusal_of_project(&source);
    assert_eq!(refused.field, "workloads.name");
    assert_eq!(
        Some(refused.location.line),
        Some(line_of(&source, "- name: aaaa"))
    );
    assert!(refused.remedy.contains("namespace"), "{}", refused.remedy);
}

/// A module of the plane's, for the tests: a directory with its database
/// cluster, as a module constructs it in code -- here read from lines, so
/// that each part is one the rules take.
fn identity(extra: &str) -> Constructed {
    // Placed by the lines only where two machines make it a choice.
    let read = taken_as_valid(&project_of_machines(
        if extra.is_empty() { 1 } else { 2 },
        &format!(
            "database_clusters:\n  - name: directory-db\n    memory: 1GiB\n{extra}    databases:\n      \
             - name: directory\nworkloads:\n  - name: directory\n    image: {IMAGE}\n    minimum_replicas: 2\n    maximum_replicas: 2\n    \
             memory: 256MiB\n    database: directory\n    migrations: {{ command: [/directory/migrate] }}\n"
        ),
    ));
    Constructed {
        workloads: read.workloads,
        database_clusters: read.database_clusters,
        ..Constructed::default()
    }
}

/// A project of three machines whose plane runs on `beta`.
fn plane_on_beta() -> Project {
    taken_as_valid(&format!("{}plane: beta\n", project_of_machines(3, "")))
}

/// Technique: equivalence partitioning of the declarers. Oracle: §3.3 and
/// §12.3 item 2, as the row adopts it -- the plane's own state is a
/// consequence of the plane: a module's workload with its database cluster
/// stands on the plane's machine, printed at the plane's line, of the trust
/// class `plane`; its objects in a namespace of their own that no
/// project's workload can have (DDS-006); and the entries it keeps are
/// counted as the project's are.
#[test]
fn the_plane_s_workload_and_its_database_cluster_stand_on_the_plane_s_machine() {
    let project = plane_on_beta();
    let context = Context::of(&project, &[]);
    let constructed = identity("");
    let platform = Platform::of(
        &context,
        &[Declared::by_the_plane(&constructed, "the identity module")],
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let plane_line = context.plane.as_ref().expect("a plane").at;
    let on_beta = |placement: &Placement| {
        assert_eq!(
            placement,
            &Placement::Plane {
                machines: ["beta".to_owned()].into(),
                at: plane_line,
            }
        );
        assert_eq!(placement.to_string(), "on beta, the plane's machine");
    };
    on_beta(&platform.database_clusters[0].placement);
    on_beta(&platform.workloads[0].declaration.placement);
    assert_eq!(platform.workloads[0].declaration.trust, Trust::Plane);
    let derived = objects::all(&platform, &NONE).expect("derived");
    let named: Vec<String> = derived.iter().map(Object::named).collect();
    // Its namespace, its Deployment and its autoscaler, named as it: no
    // disruption budget, as it may run on the plane's machine alone
    // (roadmap M5.12).
    assert_eq!(
        named,
        [
            "plane-directory",
            "plane-directory/directory",
            "plane-directory/directory"
        ]
    );
    // Its pods bound to the plane's machine, the node k3s names by it.
    let deployment = atomos_json::to_value(&derived[1]).expect("JSON");
    assert_eq!(
        deployment.pointer(
            "/spec/template/spec/affinity/nodeAffinity/\
             requiredDuringSchedulingIgnoredDuringExecution/nodeSelectorTerms/0/matchExpressions/0"
        ),
        Some(&atomos_json::json!({
            "key": "kubernetes.io/hostname",
            "operator": "In",
            "values": ["beta"],
        }))
    );
    assert_eq!(
        kept::of(&platform).text(),
        "database_cluster directory-db\ndatabase directory-db/directory\n"
    );
}

/// Technique: equivalence partitioning. Oracle: §3.3 -- the plane's state is
/// not written: a module that places its cluster itself is refused (a
/// consequence written), a project's volume of the name the plane's
/// database takes is refused (one name, one thing), and the plane's state in a project with
/// no plane is refused naming the module.
#[test]
fn the_plane_s_state_is_written_by_nobody() {
    let project = plane_on_beta();
    let context = Context::of(&project, &[]);
    let placed = identity("    machines: [alpha]\n");
    let refused = Platform::of(
        &context,
        &[Declared::by_the_plane(&placed, "the identity module")],
    )
    .expect_err("placed by the module");
    assert_eq!(refused.field(), "database_clusters.machines");

    let constructed = identity("");
    let ours = taken_as_valid(&format!(
        "{}plane: beta\nvolumes:\n  - name: directory\n    machines: [alpha]\n",
        project_of_machines(3, "")
    ));
    let refused = Platform::of(
        &Context::of(&ours, &[]),
        &[
            Declared::by_the_plane(&constructed, "the identity module"),
            Declared::by_the_project(&ours, atomos_config::project::FILE),
        ],
    )
    .expect_err("a name the plane takes");
    assert!(
        atomos_error::said(&refused).contains("\"directory\""),
        "{}",
        atomos_error::said(&refused)
    );

    let unmanaged = taken_as_valid(&project_of_machines(3, ""));
    let refused = Platform::of(
        &Context::of(&unmanaged, &[]),
        &[Declared::by_the_plane(&constructed, "the identity module")],
    )
    .expect_err("no plane");
    assert_eq!(refused.field(), "plane");
    assert!(
        atomos_error::said(&refused).contains("the identity module"),
        "{}",
        atomos_error::said(&refused)
    );
}

/// Technique: equivalence partitioning. Oracle: the derivation's one input
/// -- a module's workload whose memory, fewest or most copies it does not
/// write has no objects, and is refused at its name rather than given a
/// default.
#[test]
fn a_module_s_workload_without_its_choices_has_no_objects() {
    let project = plane_on_beta();
    for (field, unwritten) in [
        ("workloads.memory", Unchosen::Memory),
        ("workloads.maximum_replicas", Unchosen::Most),
        ("workloads.minimum_replicas", Unchosen::Fewest),
    ] {
        let read = taken_as_valid(&project_of_machines(
            1,
            &format!(
                "workloads:\n  - name: relay\n    image: {IMAGE}\n    minimum_replicas: 1\n    \
                 maximum_replicas: 1\n    memory: 64MiB\n"
            ),
        ));
        let mut constructed = Constructed {
            workloads: read.workloads,
            ..Constructed::default()
        };
        let relay = &mut constructed.workloads[0];
        match unwritten {
            Unchosen::Memory => relay.memory = None,
            Unchosen::Most => relay.maximum_replicas = None,
            Unchosen::Fewest => relay.minimum_replicas = None,
        }
        let platform = Platform::of(
            &Context::of(&project, &[]),
            &[Declared::by_the_plane(&constructed, "the mail module")],
        )
        .expect("checked");
        let refused = objects::all(&platform, &NONE).expect_err("a choice unwritten");
        assert_eq!(refused.field(), field);
    }
}

/// Which choice of a module's workload a test leaves out.
#[derive(Clone, Copy)]
enum Unchosen {
    /// `memory`.
    Memory,
    /// `maximum_replicas`.
    Most,
    /// `minimum_replicas`.
    Fewest,
}

/// Technique: equivalence partitioning of the entries' kinds. Oracle: the
/// providers the rows name -- `CloudNativePG` (M5.9), Valkey (M5.101),
/// atomos's object storage (M23), the CSI driver's class (M19.29, decision
/// 0127) -- each kind's, and no other.
#[test]
fn every_kind_of_entry_names_the_row_that_provides_it() {
    let rows: Vec<(&str, &str)> = objects::PROVIDERS
        .iter()
        .map(|provider| (provider.kind, provider.row))
        .collect();
    assert_eq!(
        rows,
        [
            ("database cluster", "M5.9"),
            ("key-value store", "M5.101"),
            ("bucket", "M23"),
            ("volume", "M19.29"),
        ]
    );
}

/// Technique: equivalence partitioning. Oracle: the one file's form -- each
/// object a document of its own, nothing where there is none.
#[test]
fn the_file_holds_each_object_a_document_and_nothing_where_there_is_none() {
    assert_eq!(objects::file(&[]), "");
    let project = taken_as_valid(&shop_and_search(["shop", "search"]));
    let file = objects_file_of(&project);
    assert_eq!(file.matches("---\n").count(), 8);
    for document in file.split("---\n").filter(|document| !document.is_empty()) {
        let read: atomos_json::Value = atomos_json::from_str(document).expect("JSON");
        assert!(read.get("apiVersion").is_some(), "{document}");
    }
}

/// Technique: equivalence partitioning of a workload's placements -- with
/// a volume, on the plane's machine, spread. Oracle: §4.1's placement rule
/// and M19.29: a workload that mounts a volume -- the one way a project's
/// workload stands on machines of its own -- is given no object until the
/// volume's claim is built (a pod without it would keep its data in the
/// container's own layer, lost at its next start); the plane's, on the
/// plane's machine, has its pods bound to that node by its name; one
/// spread is bound to none.
#[test]
fn a_workload_is_bound_where_it_stands_and_given_nothing_without_its_volume_s_claim() {
    let mounting = taken_as_valid(&project_of_machines(
        1,
        &format!(
            "volumes:\n  - name: search-index\nworkloads:\n  - name: search\n    \
             image: {IMAGE}\n    memory: 1GiB\n    mounts:\n      - volume: search-index\n        \
             path: /var/lib/search\n"
        ),
    ));
    let derived = platform(&mounting);
    assert!(matches!(
        derived.workloads[0].declaration.placement,
        Placement::With { .. }
    ));
    assert_eq!(
        objects::of(&derived.workloads[0], &NONE).expect("derived"),
        []
    );
    assert_eq!(objects_file_of(&mounting), "");
    // On the plane's machine: bound to it.
    let project = plane_on_beta();
    let constructed = identity("");
    let on_the_plane = Platform::of(
        &Context::of(&project, &[]),
        &[Declared::by_the_plane(&constructed, "the identity module")],
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let bound =
        atomos_json::to_value(&objects::of(&on_the_plane.workloads[0], &NONE).expect("derived")[1])
            .expect("JSON");
    assert_eq!(
        bound.pointer(
            "/spec/template/spec/affinity/nodeAffinity/\
             requiredDuringSchedulingIgnoredDuringExecution/nodeSelectorTerms/0/matchExpressions/0/values"
        ),
        Some(&atomos_json::json!(["beta"]))
    );
    // Spread: bound to no node.
    let spread = taken_as_valid(&shop_and_search(["shop", "search"]));
    let derived = platform(&spread);
    for running in &derived.workloads {
        assert_eq!(running.declaration.placement, Placement::Spread);
        let deployment =
            atomos_json::to_value(&objects::of(running, &NONE).expect("derived")[1]).expect("JSON");
        assert_eq!(
            deployment.pointer("/spec/template/spec/affinity"),
            None,
            "{deployment}"
        );
    }
}

/// Technique: equivalence partitioning of the two directions. Oracle:
/// §3.3's trust table and DDS-006 -- no workload reaches the other trust
/// class's state: a project's file naming the plane's database is refused
/// as it is read, the project naming only what it writes; a module's
/// workload naming the project's database is refused as a reference
/// across trust classes.
#[test]
fn no_workload_reaches_the_other_trust_class_s_database() {
    let theirs = refusal_of_project(&format!(
        "{}plane: beta\n",
        project_of_machines(
            3,
            &format!(
                "workloads:\n  - name: shop\n    image: {IMAGE}\n    minimum_replicas: 2\n    maximum_replicas: 2\n    memory: \
                 64MiB\n    database: directory\n    migrations: {{ command: [/app/migrate] }}\n"
            ),
        )
    ));
    assert_eq!(
        (theirs.field.as_str(), theirs.problem.as_str()),
        ("workloads.database", "a reference to what nobody wrote")
    );
    let shop = "database_clusters:\n  - name: shop-db\n    memory: 1GiB\n    machines: [alpha]\n    \
                databases:\n      - name: shop\n";
    let module = taken_as_valid(&project_of_machines(
        2,
        &format!(
            "{shop}workloads:\n  - name: directory\n    image: {IMAGE}\n    minimum_replicas: 2\n    maximum_replicas: 2\n    \
             memory: 256MiB\n    database: shop\n    migrations: {{ command: [/directory/migrate] }}\n"
        ),
    ));
    let constructed = Constructed {
        workloads: module.workloads,
        ..Constructed::default()
    };
    let project = taken_as_valid(&format!("{}plane: beta\n", project_of_machines(3, shop)));
    let refused = Platform::of(
        &Context::of(&project, &[]),
        &[
            Declared::by_the_plane(&constructed, "the identity module"),
            Declared::by_the_project(&project, atomos_config::project::FILE),
        ],
    )
    .expect_err("across trust classes");
    assert!(
        atomos_error::said(&refused).contains("a reference across trust classes"),
        "{}",
        atomos_error::said(&refused)
    );
}

/// `names`' workloads on one machine, in the order given.
fn workloads_named(names: &[String]) -> String {
    let mut workloads = String::from("workloads:\n");
    for name in names {
        write!(
            workloads,
            "  - name: {name}\n    image: {IMAGE}\n    minimum_replicas: 1\n    maximum_replicas: 1\n    memory: 64MiB\n"
        )
        .expect("written to a string");
    }
    project_of_machines(1, &workloads)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Technique: property. Oracle: Q-396 and the derivation's one input
    /// -- the objects are a function of the workloads' values: any set of
    /// workloads, written in any order, gives the same bytes, derived as
    /// often as it is.
    #[test]
    fn the_objects_are_the_same_bytes_in_any_order(
        names in proptest::collection::btree_set("app[a-z0-9]{1,8}", 1..5),
        turn in 0usize..5,
        reversed in any::<bool>(),
    ) {
        let names: Vec<String> = names.into_iter().collect();
        let mut other = names.clone();
        other.rotate_left(turn % names.len());
        if reversed {
            other.reverse();
        }
        let one = taken_as_valid(&workloads_named(&names));
        let again = taken_as_valid(&workloads_named(&other));
        prop_assert_eq!(objects_file_of(&one), objects_file_of(&one));
        prop_assert_eq!(objects_file_of(&one), objects_file_of(&again));
    }

    /// Technique: property. Oracle: §3.3's trust table and DDS-006 -- a
    /// project's workloads and the plane's, whatever the project's are
    /// named, share no namespace and no entry: each namespace holds one
    /// trust class's objects, and the plane's database cluster and its
    /// database are the plane's alone.
    #[test]
    fn a_project_s_workloads_share_nothing_with_the_plane_s(
        names in proptest::collection::btree_set("app[a-z0-9]{1,8}", 1..4),
    ) {
        let names: Vec<String> = names.into_iter().collect();
        let project = taken_as_valid(&format!(
            "{}plane: beta\n",
            workloads_named(&names).replacen(
                "    instances: one\n",
                "    instances: one\n  - name: beta\n    instances: one\n",
                1,
            )
        ));
        let constructed = identity("");
        let platform = Platform::of(
            &Context::of(&project, &[]),
            &[
                Declared::by_the_plane(&constructed, "the identity module"),
                Declared::by_the_project(&project, atomos_config::project::FILE),
            ],
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut namespaces: std::collections::BTreeMap<String, Trust> =
            std::collections::BTreeMap::new();
        for running in &platform.workloads {
            for object in objects::of(running, &NONE).expect("derived") {
                let namespace = object.named().split('/').next().unwrap_or_default().to_owned();
                let trust = *namespaces
                    .entry(namespace.clone())
                    .or_insert(running.declaration.trust);
                prop_assert_eq!(trust, running.declaration.trust, "{}", namespace);
            }
        }
        prop_assert_eq!(namespaces.len(), names.len() + 1);
        for cluster in &platform.database_clusters {
            prop_assert_eq!(cluster.trust, Trust::Plane);
        }
        prop_assert_eq!(
            kept::of(&platform).text(),
            "database_cluster directory-db\ndatabase directory-db/directory\n"
        );
    }

    /// Technique: property. Oracle: decision 0431 point 3 -- for any
    /// fewest and most copies, the most no fewer: an autoscaler between
    /// the two as written, a fixed count's too; and the Deployment the same
    /// whatever the bounds, with no count of its own.
    #[test]
    fn the_autoscaler_holds_the_bounds_as_written(
        least in 1u32..40,
        more in 0u32..40,
    ) {
        let most = least + more;
        let project = taken_as_valid(&project_of_machines(
            2,
            &format!(
                "workloads:\n  - name: web\n    image: {IMAGE}\n    minimum_replicas: {least}\n    \
                 maximum_replicas: {most}\n    memory: 64MiB\n"
            ),
        ));
        let objects = objects_of(&project, "web");
        prop_assert_eq!(objects.len(), 4);
        let autoscaler = &objects[2].1;
        prop_assert_eq!(objects[2].0.as_str(), "HorizontalPodAutoscaler");
        prop_assert_eq!(
            autoscaler.pointer("/spec/minReplicas"),
            Some(&atomos_json::json!(least))
        );
        prop_assert_eq!(
            autoscaler.pointer("/spec/maxReplicas"),
            Some(&atomos_json::json!(most))
        );
        let fixed = taken_as_valid(&project_of_machines(
            2,
            &format!(
                "workloads:\n  - name: web\n    image: {IMAGE}\n    minimum_replicas: 1\n    \
                 maximum_replicas: 1\n    memory: 64MiB\n"
            ),
        ));
        prop_assert_eq!(&objects[1], &objects_of(&fixed, "web")[1]);
    }

    /// Technique: property. Oracle: §3.3's trust table and DDS-006 -- a
    /// project's workload never shares a namespace with the plane's,
    /// whatever the two are named.
    #[test]
    fn a_project_s_namespace_is_never_the_plane_s(
        ours in "[a-z][a-z0-9-]{0,53}",
        theirs in "[a-z][a-z0-9-]{0,53}",
    ) {
        prop_assert_ne!(
            objects::namespace(Trust::Project, &ours),
            objects::namespace(Trust::Plane, &theirs)
        );
    }
}

/// Technique: equivalence partitioning of a workload's source, a local
/// image beside one of a registry. Oracle: Q-709 and roadmap M5.35 -- a
/// local image's digest is the build's to find and the lock list's to
/// hold, so until that pin is built its workload is given no object (a
/// Deployment naming a tag would not be held to the image the build took),
/// while the registry's workload beside it is given its own.
#[test]
fn a_workload_of_a_local_image_is_given_nothing_until_its_pin_is_built() {
    let project = taken_as_valid(&project_of_machines(
        1,
        &format!(
            "workloads:\n  - name: shop\n    local_image: localhost/shop:1.4\n    minimum_replicas: 2\n    \
             maximum_replicas: 2\n    memory: 512MiB\n  - name: search\n    image: {IMAGE}\n    \
             minimum_replicas: 1\n    maximum_replicas: 1\n    memory: 1GiB\n"
        ),
    ));
    let derived = platform(&project);
    let of = |name: &str| {
        let running = derived
            .workloads
            .iter()
            .find(|running| running.declaration.declared.name.value == name)
            .expect("declared");
        objects::of(running, &NONE).expect("derived")
    };
    assert_eq!(of("shop"), []);
    let search = atomos_json::to_value(&of("search")[1]).expect("JSON");
    assert_eq!(
        search.pointer("/spec/template/spec/containers/0/image"),
        Some(&atomos_json::json!(IMAGE))
    );
}

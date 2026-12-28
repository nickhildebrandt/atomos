// SPDX-License-Identifier: Apache-2.0

//! What the workloads' and the entries' lines raise (decision 0154): each a
//! held finding at the line that weakens, about the subject an
//! acknowledgement names.

use atomos_catalogue::Kind;
use atomos_config::schema::acknowledge::Lapse;
use atomos_config::warnings::{Warning, said_of_the_project, stops};
use atomos_config::workload::findings::raised;

use super::{IMAGE, line_of, platform, project_of_machines, taken_as_valid};

/// A workload `search` that mounts `index`, the project's other lines
/// `more`.
fn mounting(more: &str) -> String {
    project_of_machines(
        1,
        &format!(
            "volumes:\n  - name: index\n{more}workloads:\n  - name: search\n    image: \
             {IMAGE}\n    memory: 1GiB\n    mounts:\n      - volume: index\n        path: \
             /srv/index\n"
        ),
    )
}

/// The findings `source` raises but the one every project with workloads
/// raises while nothing runs them, which [`what_nothing_runs_yet_is_said_once`]
/// holds.
fn raised_by(source: &str) -> Vec<Warning> {
    let project = taken_as_valid(source);
    raised(&platform(&project))
        .into_iter()
        .filter(|finding| finding.id() != "unbuilt-workloads")
        .collect()
}

/// Technique: equivalence partitioning. Oracle: §6a -- a line accepted and
/// not acted on is said: `unbuilt-workloads`, held, once, at the project
/// file's first line of a workload or an entry; nothing where it declares
/// none.
#[test]
fn what_nothing_runs_yet_is_said_once() {
    let source = mounting("");
    let project = taken_as_valid(&source);
    let unbuilt: Vec<Warning> = raised(&platform(&project))
        .into_iter()
        .filter(|finding| finding.id() == "unbuilt-workloads")
        .collect();
    assert_eq!(unbuilt.len(), 1);
    assert_eq!(unbuilt[0].entry.kind, Kind::Held);
    assert_eq!(unbuilt[0].subject, None);
    let (field, at) = unbuilt[0].at.clone().expect("at a line");
    assert_eq!(field, "volumes");
    assert_eq!(at.line, line_of(&source, "- name: index"));
    let none = taken_as_valid(&project_of_nothing());
    assert_eq!(raised(&platform(&none)), Vec::<Warning>::new());
}

/// Technique: equivalence partitioning of what a project declares.
/// Oracle: decision 0154 and roadmap M5.87 -- `unbuilt-workloads` names
/// only what this project waits for: a project of a bucket alone waits for
/// a cluster and the bucket's provider (M23), and for no image, as it runs
/// none; one with a workload waits for the images too (M5.35), and one of
/// a local image for that workload's image besides
/// ([`a_local_image_s_workload_is_named_built_and_not_deployed`]).
#[test]
fn what_nothing_runs_yet_names_only_what_the_project_waits_for() {
    let bucket = unbuilt_facts(&project_of_machines(1, "buckets:\n  - name: media\n"));
    assert_eq!(
        bucket,
        "a cluster: no site writes one (sites.cluster); each bucket's objects, from atomos's \
         own object storage (roadmap M23)"
    );
    let running = unbuilt_facts(&mounting(""));
    assert!(
        running.contains("the images on the cluster's machines"),
        "{running}"
    );
    assert!(!running.contains("local image"), "{running}");
}

/// The facts `unbuilt-workloads` is raised with for `source`.
fn unbuilt_facts(source: &str) -> String {
    let project = taken_as_valid(source);
    raised(&platform(&project))
        .into_iter()
        .find(|finding| finding.id() == "unbuilt-workloads")
        .and_then(|finding| finding.facts)
        .map(String::from)
        .expect("raised with its facts")
}

/// Requirement: the coordinator's ruling of 2026-12-28 on Q-709 -- a
/// workload of a local image is built and not deployed until the lock list
/// pins it (roadmap M5.35), and `atomos validate` says so, naming the
/// workload and its image, in the held `unbuilt-workloads` (the register's
/// part for M5.35, so that no new part stands without the owner's grant,
/// C-LISTS-2); a workload of a registry's image is named by nothing of the
/// kind. Technique: equivalence partitioning of a workload's image source.
/// Oracle: the facts, which differ from the registry image's by exactly
/// that workload's clause.
#[test]
fn a_local_image_s_workload_is_named_built_and_not_deployed() {
    let running = unbuilt_facts(&mounting(""));
    let local = unbuilt_facts(&mounting("").replace(
        &format!("image: {IMAGE}"),
        "local_image: localhost/shop:1.4",
    ));
    let clause = "search's local image localhost/shop:1.4, which every build takes and keeps by \
                  its digest and nothing deploys until the lock list pins it (roadmap M5.35)";
    assert!(local.contains(clause), "{local}");
    assert_eq!(local.replacen(&format!("; {clause}"), "", 1), running);
}

/// A project with no workload and no entry.
fn project_of_nothing() -> String {
    project_of_machines(1, "")
}

/// Technique: equivalence partitioning, read from a project file. Oracle:
/// decision 0154 -- `local-state` is held, raised at the mount's line about
/// the workload, and the project's acknowledgement naming that subject and
/// the digest of its facts answers it; one without the digest names it and
/// answers nothing (evening item 3.4 (a)), and one naming another subject
/// does not name it at all.
#[test]
fn local_state_is_raised_at_the_mount_and_answered_by_its_subject() {
    let source = mounting("");
    let findings = raised_by(&source);
    assert_eq!(findings.len(), 1, "{findings:?}");
    let finding = &findings[0];
    assert_eq!(finding.id(), "local-state");
    assert_eq!(finding.entry.kind, Kind::Held);
    assert_eq!(finding.subject.as_deref(), Some("search"));
    let (field, at) = finding.at.clone().expect("at a line");
    assert_eq!(field, "workloads.mounts.volume");
    assert_eq!(at.line, line_of(&source, "- volume: index"));

    let digest = finding.digest().expect("held for its facts");
    let acknowledged = |subject: &str, digest: Option<&str>| {
        let digest = digest.map_or_else(String::new, |digest| format!("    digest: {digest}\n"));
        let text = format!(
            "{source}acknowledge:\n  - warning: local-state\n    subject: {subject}\n{digest}    \
             because: the index is rebuilt in minutes\n"
        );
        let project = taken_as_valid(&text);
        let (said, answered) =
            said_of_the_project(&project.acknowledge, raised(&platform(&project)));
        let local = said
            .into_iter()
            .find(|said| said.warning.id() == "local-state")
            .expect("raised");
        (local, answered)
    };
    let (said, answered) = acknowledged("search", Some(&digest));
    assert!(!stops(&said));
    assert_eq!(said.lapsed, None);
    assert!(answered.contains(&("local-state", Some("search".to_owned()))));
    let (said, answered) = acknowledged("search", None);
    assert!(
        stops(&said),
        "an acknowledgement without the digest answers nothing"
    );
    assert_eq!(
        said.lapsed,
        Some(Lapse::Undigested {
            now: digest.clone()
        })
    );
    assert!(answered.contains(&("local-state", Some("search".to_owned()))));
    let (said, answered) = acknowledged("other", Some(&digest));
    assert!(
        stops(&said),
        "another subject's acknowledgement answers nothing"
    );
    assert!(answered.is_empty());
}

/// Technique: equivalence partitioning of the weakening lines. Oracle: the
/// study's §4.3 list of what is written only to weaken -- `at_start`,
/// `password_authentication`, `backed_up: false` -- each raises its held
/// finding at its line, about its subject.
#[test]
fn each_weakening_line_raises_its_finding_about_its_subject() {
    let source = project_of_machines(
        1,
        &format!(
            "database_clusters:
  - name: db
    memory: 1GiB
    databases:
      - name: shop
      - name: reports
        connection_limit: 5
        reachable_from: [lan]
        password_authentication: scram-sha-256
key_value_stores:
  - name: queue
    memory: 64MiB
    evicting: false
    backed_up: false
buckets:
  - name: exports
    backed_up: false
workloads:
  - name: shop
    image: {IMAGE}
    memory: 256MiB
    minimum_replicas: 2
    maximum_replicas: 2
    database: shop
    migrations: {{ at_start: true }}
    key_value_stores: [queue]
"
        ),
    )
    .replace(
        "      - name: shop\n      - name: reports\n",
        "      - name: shop\n        connection_limit: 20\n      - name: reports\n",
    );
    let findings: Vec<(String, Option<String>, u64)> = raised_by(&source)
        .into_iter()
        .map(|finding| {
            (
                finding.id().to_owned(),
                finding.subject.clone(),
                finding.at.expect("a line").1.line,
            )
        })
        .collect();
    let expected = [
        ("database-migrates-at-start", "shop"),
        ("database-password", "reports"),
        ("not-backed-up", "queue"),
        ("not-backed-up", "exports"),
    ];
    assert_eq!(findings.len(), expected.len(), "{findings:?}");
    for (id, subject) in expected {
        assert!(
            findings
                .iter()
                .any(|(raised, about, _)| raised == id && about.as_deref() == Some(subject)),
            "{id} of {subject}: {findings:?}"
        );
    }
    let at_start = findings
        .iter()
        .find(|(id, ..)| id == "database-migrates-at-start")
        .expect("raised");
    assert_eq!(at_start.2, line_of(&source, "at_start: true"));
}

/// Technique: equivalence partitioning. Oracle: a store that evicts keeps
/// nothing and raises nothing; a workload that mounts nothing raises no
/// `local-state`.
#[test]
fn what_keeps_nothing_raises_nothing() {
    let source = project_of_machines(
        1,
        &format!(
            "key_value_stores:\n  - name: cache\n    memory: 64MiB\n    evicting: true\nworkloads:\n  \
             - name: web\n    image: {IMAGE}\n    memory: 64MiB\n    minimum_replicas: 1\n    maximum_replicas: 1\n    \
             key_value_stores: [cache]\n"
        ),
    );
    assert_eq!(raised_by(&source), Vec::<Warning>::new());
}

/// Technique: equivalence partitioning of the declarers, F2's provable
/// case. Oracle: F2 (2026-12-20) -- a single copy with a local volume is
/// provably down while its machine is, whoever declares it: a module's
/// workload that mounts a volume raises `local-state` as the project's
/// does. Copies each with a volume of their own, F2's other cases, wait for
/// replconfig (M5.116), so no declaration says one replicates itself.
#[test]
fn a_single_copy_with_a_local_volume_raises_local_state_whoever_declares_it() {
    // The plane's state stands on the plane's machine: a project that
    // writes one.
    let project = taken_as_valid(&format!("{}plane: alpha\n", mounting("")));
    let context = atomos_config::workload::Context::of(&project, &[]);
    for trust in [
        atomos_config::workload::Trust::Plane,
        atomos_config::workload::Trust::Project,
    ] {
        let declared = atomos_config::workload::Declared {
            trust,
            file: "a declarer",
            workloads: &project.workloads,
            database_clusters: &[],
            key_value_stores: &[],
            buckets: &[],
            volumes: &project.volumes,
        };
        let platform = atomos_config::workload::Platform::of(&context, &[declared])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let local: Vec<String> = raised(&platform)
            .iter()
            .filter(|finding| finding.id() == "local-state")
            .map(|finding| finding.subject.clone().unwrap_or_default())
            .collect();
        assert_eq!(local, ["search"], "{trust:?}");
    }
}

/// Requirement: Q-617 (roadmap M4.83) -- a finding about the project is
/// weighed by its own impact against the tier of the project's scale, and
/// a finding whose entry names no impact is passed on as it was raised,
/// unweighed. Technique: equivalence partitioning -- a held finding at the
/// smallest and the largest tier, and an operational one. Oracle: the risk
/// matrix after NIST SP 800-30 Rev. 1 (Table I-2) as `risk::severity`
/// documents it, stated as values: a medium impact is low for a household
/// and high for 250 or more.
#[test]
fn a_finding_is_weighed_by_its_impact_and_the_tier_and_one_of_no_impact_is_left_unweighed() {
    use atomos_catalogue::Severity;
    use atomos_config::risk::Tier;
    use atomos_config::warnings::{CLIENTS_ISOLATED_ON_A_WIRE, LOCAL_STATE};
    use atomos_config::workload::findings::weighed;
    let held = Warning::held(&LOCAL_STATE, "volume: index; copies: 1", "said").of("search");
    let unheld = Warning::new(&CLIENTS_ISOLATED_ON_A_WIRE, "said");
    assert_eq!(LOCAL_STATE.impact, Some(Severity::Medium));
    assert_eq!(CLIENTS_ISOLATED_ON_A_WIRE.impact, None);
    let severities = |tier| {
        weighed(vec![held.clone(), unheld.clone()], tier)
            .into_iter()
            .map(|finding| (finding.id(), finding.severity))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        severities(Tier::Micro),
        [
            ("local-state", Some(Severity::Low)),
            ("clients-isolated-on-a-wire", None)
        ]
    );
    assert_eq!(
        severities(Tier::Large),
        [
            ("local-state", Some(Severity::High)),
            ("clients-isolated-on-a-wire", None)
        ]
    );
    // Unweighed, it is the finding as it was raised, nothing else changed.
    assert_eq!(weighed(vec![unheld.clone()], Tier::Large), [unheld]);
}

// SPDX-License-Identifier: Apache-2.0

//! A workload's secrets (roadmap M5.37; research `platform-services.md`
//! §5.10, §6.3, `cluster-secrets.md` §4.7): the variables of its
//! `environment` that take a secret, the files under `/run/secrets/`, the
//! entries the build makes for it, and what its Deployment is given of
//! them.
//!
//! The oracle of every test is §6.3's projection rule, stated here as
//! expected values: each variable has exactly one source; a `secret_file`
//! variable's value is the path of a file the projection holds,
//! `/run/secrets/<variable>`; every file is `0440` under the pod's
//! `fsGroup`; the Secret is mounted as a directory, never by `subPath`; and
//! the pod template carries each projected entry's generation.

use atomos_config::schema::acknowledge::Lapse;
use atomos_config::warnings::{Warning, said_of_the_project, stops};
use atomos_config::workload::findings::raised;
use atomos_config::workload::objects;
use atomos_config::workload::projection::{
    FS_GROUP, GENERATIONS, Generations, MODE, Projection, SECRET, VaultEntry,
};
use atomos_json::Value;
use atomos_vault::generation::{Built, Generation, Kept, State};
use proptest::prelude::*;

use super::{IMAGE, line_of, platform, project_of_machines, refusal_of_project, taken_as_valid};

/// A project whose workload `shop` writes `lines` after its memory.
fn shop(lines: &str) -> String {
    project_of_machines(
        1,
        &format!(
            "workloads:\n  - name: shop\n    image: {IMAGE}\n    minimum_replicas: 2\n    \
             maximum_replicas: 2\n    memory: 512MiB\n{lines}"
        ),
    )
}

/// The Deployment of `shop` in `source`, with `generations`, as JSON.
fn deployment(source: &str, generations: &Generations) -> Value {
    let project = taken_as_valid(source);
    let platform = platform(&project);
    let running = platform.workloads.first().expect("a workload");
    let derived = objects::of(running, generations).expect("derived");
    derived
        .iter()
        .find(|object| object.kind() == "Deployment")
        .map(|object| atomos_json::to_value(object).expect("JSON"))
        .expect("a Deployment")
}

/// The objects of `shop` in `source`, with `generations`, as the file the
/// cluster is given.
fn written_objects(source: &str, generations: &Generations) -> String {
    let project = taken_as_valid(source);
    let platform = platform(&project);
    let running = platform.workloads.first().expect("a workload");
    objects::file(&objects::of(running, generations).expect("derived"))
}

/// `value` at the JSON pointer `pointer`.
fn at<'v>(value: &'v Value, pointer: &str) -> &'v Value {
    value
        .pointer(pointer)
        .unwrap_or_else(|| panic!("nothing at {pointer} of {value}"))
}

/// The generations `pairs` name, each settled at its number.
fn generations(pairs: &[(&str, u64)]) -> Generations {
    pairs
        .iter()
        .map(|(entry, number)| {
            let active = Kept {
                generation: Generation::of(*number).expect("a generation"),
                state: State::Active,
                since: None,
            };
            (
                (*entry).to_owned(),
                atomos_vault::generation::Generations::read(&[active]).expect("settled"),
            )
        })
        .collect()
}

const LINES: &str = "    environment:\n      - { name: STRIPE_API_KEY_FILE, secret_file: vault:stripe-key }\n      \
                     - { name: SECRET_KEY_BASE, secret: vault:shop-key-base }\n    secret_files: \
                     [vault:shop-certificate]\n    generated: [vault:shop-key-base]\n";

/// Verifies: REQ-CLUSTER-154.
/// Technique: equivalence partitioning (a workload with secrets, one
/// without). Oracle: §6.3 -- the Secret mounted whole at `/run/secrets`,
/// read-only, `0440`, the pod's `fsGroup`; a `secret_file` variable the
/// file's path, a `secret` variable the Secret's key of its name; the pod
/// template's annotation each entry's generation. Without a secret, none
/// of it.
#[test]
fn a_workload_s_secrets_are_one_secret_mounted_whole_at_run_secrets() {
    let known = generations(&[
        ("stripe-key", 3),
        ("shop-key-base", 1),
        ("shop-certificate", 2),
    ]);
    let deployment = deployment(&shop(LINES), &known);
    let pod = at(&deployment, "/spec/template/spec");
    assert_eq!(
        at(pod, "/volumes"),
        &atomos_json::json!([{
            "name": "secrets",
            "secret": { "secretName": SECRET, "defaultMode": MODE }
        }])
    );
    assert_eq!(MODE, 0o440);
    assert_eq!(
        at(pod, "/securityContext/fsGroup"),
        &atomos_json::json!(FS_GROUP)
    );
    let container = at(pod, "/containers/0");
    assert_eq!(
        at(container, "/volumeMounts"),
        &atomos_json::json!([{ "name": "secrets", "mountPath": "/run/secrets", "readOnly": true }])
    );
    assert_eq!(
        at(container, "/env"),
        &atomos_json::json!([
            {
                "name": "SECRET_KEY_BASE",
                "valueFrom": { "secretKeyRef": { "name": SECRET, "key": "SECRET_KEY_BASE" } }
            },
            { "name": "STRIPE_API_KEY_FILE", "value": "/run/secrets/STRIPE_API_KEY_FILE" }
        ])
    );
    assert_eq!(
        at(&deployment, "/spec/template/metadata/annotations"),
        &atomos_json::json!({
            GENERATIONS: "shop-certificate=2,shop-key-base=1,stripe-key=3"
        })
    );
    assert_eq!(GENERATIONS, "atomos.ts13.de/generations");

    let plain = deployment_of_plain();
    for absent in [
        "/spec/template/spec/volumes",
        "/spec/template/spec/securityContext/fsGroup",
        "/spec/template/spec/containers/0/env",
        "/spec/template/spec/containers/0/volumeMounts",
        "/spec/template/metadata/annotations",
    ] {
        assert_eq!(plain.pointer(absent), None, "{absent}");
    }
}

fn deployment_of_plain() -> Value {
    deployment(&shop(""), &Generations::new())
}

/// Verifies: REQ-CLUSTER-140.
/// Technique: boundary (the bounds a rollout keeps), equivalence
/// partitioning (a workload given secrets, one given none). Oracle:
/// cluster-secrets §4.7 "the copies replaced one by one" -- no copy fewer
/// than asked and one more at the most, never Kubernetes's quarter at once.
#[test]
fn a_deployment_replaces_its_copies_one_by_one() {
    for deployment in [
        deployment(&shop(LINES), &generations(&[("stripe-key", 1)])),
        deployment_of_plain(),
    ] {
        assert_eq!(
            at(&deployment, "/spec/strategy"),
            &atomos_json::json!({
                "type": "RollingUpdate",
                "rollingUpdate": { "maxUnavailable": 0, "maxSurge": 1 }
            })
        );
    }
}

/// Technique: round trip through atomos's one model of generations,
/// equivalence partitioning (settled, staged, a number that is no
/// generation's). Oracle: decision 0060 as amended 2026-12-30 -- the record
/// of a member's build keeps each entry's active generation and every one
/// kept, in the entries' order, and reads back as the model says them.
#[test]
fn the_record_keeps_each_entry_s_generations_as_the_model_says_them() {
    let settled = atomos_vault::generation::Generations::first(None);
    let staged = atomos_vault::generation::Generations::first(Some(1))
        .staging(2)
        .expect("phase 1");
    let known: Generations = [("b".to_owned(), staged), ("a".to_owned(), settled)].into();
    let each = VaultEntry::each(&known);
    assert_eq!(
        each,
        [
            VaultEntry {
                entry: "a".to_owned(),
                active: 1,
                kept: vec![1],
            },
            VaultEntry {
                entry: "b".to_owned(),
                active: 1,
                kept: vec![1, 2],
            },
        ]
    );
    assert_eq!(each[1].built(), Some(Built::of(&staged)));
    for (active, kept) in [(0, vec![0]), (1, vec![1, 0])] {
        let entry = VaultEntry {
            entry: "c".to_owned(),
            active,
            kept,
        };
        assert_eq!(entry.built(), None, "{entry:?}");
    }
}

/// Verifies: REQ-CLUSTER-140.
/// Technique: state transition of an entry's generation. Oracle:
/// cluster-secrets §4.7 -- a new active generation changes the pod
/// template, so that the Deployment replaces the copies; an entry not yet
/// in the vault is left out of the annotation, nothing of it written.
#[test]
fn a_new_generation_changes_the_pod_template_and_nothing_else() {
    let before = deployment(
        &shop(LINES),
        &generations(&[("stripe-key", 3), ("shop-key-base", 1)]),
    );
    let after = deployment(
        &shop(LINES),
        &generations(&[("stripe-key", 3), ("shop-key-base", 2)]),
    );
    assert_ne!(before, after);
    let mut without_annotations = after.clone();
    *without_annotations
        .pointer_mut("/spec/template/metadata/annotations")
        .expect("annotated") = at(&before, "/spec/template/metadata/annotations").clone();
    assert_eq!(without_annotations, before);
    assert_eq!(
        at(&before, "/spec/template/metadata/annotations"),
        &atomos_json::json!({ GENERATIONS: "shop-key-base=1,stripe-key=3" })
    );
}

/// Verifies: REQ-CLUSTER-155.
/// Technique: equivalence partitioning of a variable's sources (one, two,
/// none, a key of none). Oracle: §6.3 "each variable with exactly one
/// source" -- two, or none, refused at the variable's line, naming the
/// keys, as a configuration's own variable with two sources or none is;
/// a key no source has is no field.
#[test]
fn a_variable_takes_one_source_and_no_other() {
    for (lines, problem) in [
        (
            "    environment:\n      - { name: KEY, secret_file: vault:one, secret: vault:two }\n",
            "a variable with both `secret_file` and `secret`",
        ),
        (
            "    environment:\n      - { name: KEY }\n",
            "a variable with neither `secret_file` nor `secret`",
        ),
    ] {
        let source = shop(lines);
        let refusal = refusal_of_project(&source);
        assert_eq!(refusal.field, "workloads.environment", "{lines}");
        assert_eq!(refusal.problem, problem, "{lines}");
        assert!(refusal.expected.contains("exactly one source"), "{lines}");
        assert_eq!(
            refusal.location.line,
            line_of(&source, "name: KEY"),
            "{lines}"
        );
    }
    let error = super::read_source(&shop(
        "    environment:\n      - { name: KEY, value: plain }\n",
    ))
    .expect_err("refused");
    let said = atomos_error::said(&error);
    assert!(said.contains("value"), "{said}");
    let taken = taken_as_valid(&shop(
        "    environment:\n      - { name: KEY, secret: vault:one }\n",
    ));
    let variable = taken
        .workloads
        .first()
        .and_then(|workload| workload.environment.first())
        .expect("a variable");
    assert!(
        matches!(
            variable.source(),
            Some(atomos_config::schema::environment::Source::Secret(entry))
                if entry.value.entry() == "one"
        ),
        "{variable:?}"
    );
}

/// Verifies: REQ-CLUSTER-155.
/// Technique: equivalence partitioning, boundary. Oracle: the rules of
/// §5.10 and the C7 addendum -- a variable a portable name; each reference
/// an entry's name; one file name once, a variable's by the variable, a
/// file's by its entry; an entry generated is used by the workload, and
/// named once.
#[test]
fn what_cannot_be_projected_is_refused_at_its_line() {
    for (lines, field, at_text) in [
        (
            "    environment:\n      - { name: 1KEY, secret_file: vault:one }\n",
            "workloads.environment.name",
            "1KEY",
        ),
        (
            "    environment:\n      - { name: KEY, secret_file: vault:one }\n      \
             - { name: KEY, secret: vault:two }\n",
            "workloads.environment.name",
            "vault:two",
        ),
        (
            "    environment:\n      - { name: KEY, secret_file: plain-text }\n",
            "workloads.environment.secret_file",
            "name: KEY",
        ),
        (
            "    environment:\n      - { name: KEY, secret: vault:Upper }\n",
            "workloads.environment.secret",
            "name: KEY",
        ),
        (
            "    environment:\n      - { name: one, secret_file: vault:one }\n    \
             secret_files: [vault:one]\n",
            "workloads.secret_files",
            "secret_files",
        ),
        (
            "    secret_files: [vault:one, vault:one]\n",
            "workloads.secret_files",
            "secret_files",
        ),
        (
            "    secret_files: [vault:one]\n    generated: [vault:two]\n",
            "workloads.generated",
            "generated",
        ),
        (
            "    secret_files: [vault:one]\n    generated: [vault:one, vault:one]\n",
            "workloads.generated",
            "generated",
        ),
        (
            "    secret_files: [vault:one]\n    generated: [secret]\n",
            "workloads.generated",
            "generated",
        ),
        (
            "    secret_files: [not-a-reference]\n",
            "workloads.secret_files",
            "secret_files",
        ),
    ] {
        let source = shop(lines);
        let refusal = refusal_of_project(&source);
        assert_eq!(refusal.field, field, "{lines}");
        assert_eq!(refusal.location.line, line_of(&source, at_text), "{lines}");
    }
}

/// Technique: equivalence partitioning. Oracle: §6.3 -- `secret` is the
/// weakening `secret-in-environment`, held at its variable's line about
/// the workload, answered by an acknowledgement of that subject with the
/// digest of its facts; `secret_file` raises nothing.
#[test]
fn a_secret_in_a_variable_is_held_until_acknowledged() {
    let source = shop(
        "    environment:\n      - { name: TOKEN_FILE, secret_file: vault:token }\n      \
         - { name: STRIPE_API_KEY, secret: vault:stripe-key }\n",
    );
    let project = taken_as_valid(&source);
    let held: Vec<Warning> = raised(&platform(&project))
        .into_iter()
        .filter(|finding| finding.id() == "secret-in-environment")
        .collect();
    assert_eq!(held.len(), 1, "{held:?}");
    assert_eq!(held[0].subject.as_deref(), Some("shop"));
    let (field, location) = held[0].at.clone().expect("at a line");
    assert_eq!(field, "workloads.environment.secret");
    assert_eq!(location.line, line_of(&source, "name: STRIPE_API_KEY,"));
    assert!(held[0].text.contains("STRIPE_API_KEY"), "{}", held[0].text);
    let digest = held[0].digest().expect("held for its facts");

    let answered = |digest: Option<&str>| {
        let digest = digest.map_or_else(String::new, |digest| format!("    digest: {digest}\n"));
        let text = format!(
            "{source}acknowledge:\n  - warning: secret-in-environment\n    subject: shop\n\
             {digest}    because: the payment library reads its key from this variable alone\n"
        );
        let project = taken_as_valid(&text);
        let (said, _) = said_of_the_project(&project.acknowledge, raised(&platform(&project)));
        said.into_iter()
            .find(|said| said.warning.id() == "secret-in-environment")
            .expect("raised")
    };
    let acknowledged = answered(Some(&digest));
    assert!(!stops(&acknowledged));
    let unacknowledged = answered(None);
    assert!(stops(&unacknowledged));
    assert_eq!(
        unacknowledged.lapsed.map(|lapsed| lapsed.why),
        Some(Lapse::Undigested { now: digest })
    );

    let files_only = taken_as_valid(&shop(
        "    environment:\n      - { name: TOKEN_FILE, secret_file: vault:token }\n",
    ));
    assert!(
        raised(&platform(&files_only))
            .iter()
            .all(|finding| !finding.id().starts_with("secret-in-")),
    );
}

/// Technique: equivalence partitioning (a public prefix of each framework,
/// a name of none). Oracle: projectsecrets §2.2 -- a secret under a name a
/// framework puts into its pages is held, about the workload, at its line;
/// the same secret under another name is not.
#[test]
fn a_secret_under_a_public_name_is_held_and_under_another_is_not() {
    for prefix in [
        "VITE_",
        "NEXT_PUBLIC_",
        "REACT_APP_",
        "PUBLIC_",
        "NUXT_PUBLIC_",
        "EXPO_PUBLIC_",
    ] {
        let source = shop(&format!(
            "    environment:\n      - {{ name: STRIPE_FILE, secret_file: vault:other }}\n      \
             - {{ name: {prefix}KEY_FILE, secret_file: vault:stripe-key }}\n"
        ));
        let project = taken_as_valid(&source);
        let public: Vec<Warning> = raised(&platform(&project))
            .into_iter()
            .filter(|finding| finding.id() == "secret-in-public-variable")
            .collect();
        assert_eq!(public.len(), 1, "{prefix}");
        assert_eq!(public[0].subject.as_deref(), Some("shop"));
        assert_eq!(
            public[0].at.clone().expect("at a line").1.line,
            line_of(&source, "KEY_FILE,")
        );
    }
    let private = taken_as_valid(&shop(
        "    environment:\n      - { name: STRIPE_KEY_FILE, secret_file: vault:stripe-key }\n",
    ));
    assert!(
        raised(&platform(&private))
            .iter()
            .all(|finding| finding.id() != "secret-in-public-variable")
    );
}

/// Technique: equivalence partitioning. Oracle: §6a -- what nothing acts
/// on yet is said: the Secret's writer, while a workload projects any.
#[test]
fn a_secret_nothing_writes_yet_is_said() {
    let unbuilt = |source: &str| {
        let project = taken_as_valid(source);
        raised(&platform(&project))
            .into_iter()
            .find(|finding| finding.id() == "unbuilt-workloads")
            .expect("raised")
            .text
    };
    assert!(unbuilt(&shop(LINES)).contains("each workload's Secret"));
    assert!(!unbuilt(&shop("")).contains("each workload's Secret"));
}

/// Technique: equivalence partitioning. Oracle: the references a member
/// carries -- every entry a workload names, at its line, the generated
/// ones so marked -- are what the build resolves against the vault.
#[test]
fn every_entry_a_workload_names_is_named_once_where_it_is_written() {
    let source = shop(LINES);
    let project = taken_as_valid(&source);
    let platform = platform(&project);
    let named = atomos_config::workload::projection::named(
        platform
            .workloads
            .first()
            .expect("a workload")
            .declaration
            .declared,
    );
    let mut said: Vec<(String, &str, u64, bool)> = named
        .iter()
        .map(|named| {
            (
                named.entry.clone(),
                named.field.path(),
                named.at.line,
                named.generated,
            )
        })
        .collect();
    said.sort();
    assert_eq!(
        said,
        [
            (
                "shop-certificate".to_owned(),
                "workloads.secret_files",
                line_of(&source, "secret_files"),
                false
            ),
            (
                "shop-key-base".to_owned(),
                "workloads.environment.secret",
                line_of(&source, "SECRET_KEY_BASE"),
                true
            ),
            (
                "stripe-key".to_owned(),
                "workloads.environment.secret_file",
                line_of(&source, "STRIPE_API_KEY_FILE"),
                false
            ),
        ]
    );
}

/// A variable's name, as a workload writes one.
fn variable() -> impl Strategy<Value = String> {
    "[A-Z_][A-Z0-9_]{0,12}"
}

/// A variable's source, as its line writes it.
fn written_source() -> impl Strategy<Value = (bool, String)> {
    (any::<bool>(), "[a-z][a-z0-9]{0,6}")
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-CLUSTER-154.
    /// Technique: property-based (random environments, each written in
    /// any order). Oracle: §6.3 -- each `secret_file` variable's value is
    /// `/run/secrets/<variable>`, a key of the one Secret the pod mounts
    /// whole; each `secret` variable reads the Secret's key of its name;
    /// every file `0440` under the pod's group; the same lines derive the
    /// same bytes in any order.
    #[test]
    fn every_variable_names_a_file_the_projection_holds(
        written in prop::collection::btree_map(variable(), written_source(), 1..6),
        reversed in any::<bool>(),
    ) {
        let mut lines: Vec<String> = written
            .iter()
            .map(|(name, (file, entry))| {
                let word = if *file { "secret_file" } else { "secret" };
                format!("      - {{ name: {name}, {word}: vault:{entry} }}\n")
            })
            .collect();
        let forward = shop(&format!("    environment:\n{}", lines.concat()));
        if reversed {
            lines.reverse();
        }
        let other = shop(&format!("    environment:\n{}", lines.concat()));
        let known: Generations = written
            .values()
            .map(|(_, entry)| (entry.clone(), atomos_vault::generation::Generations::first(None)))
            .collect();
        prop_assert_eq!(written_objects(&forward, &known), written_objects(&other, &known));
        let one = deployment(&forward, &known);
        let pod = at(&one, "/spec/template/spec");
        prop_assert_eq!(at(pod, "/volumes/0/secret/defaultMode"), &atomos_json::json!(0o440));
        prop_assert_eq!(at(pod, "/volumes/0/secret/secretName"), &atomos_json::json!(SECRET));
        prop_assert_eq!(at(pod, "/securityContext/fsGroup"), &atomos_json::json!(FS_GROUP));
        let mount = at(pod, "/containers/0/volumeMounts/0");
        prop_assert_eq!(at(mount, "/mountPath"), &atomos_json::json!("/run/secrets"));
        prop_assert_eq!(mount.pointer("/subPath"), None);
        let env = at(pod, "/containers/0/env").as_array().expect("a list");
        prop_assert_eq!(env.len(), written.len());
        let project = taken_as_valid(&forward);
        let platform = platform(&project);
        let projected = Projection::of(
            platform.workloads.first().expect("a workload").declaration.declared,
        );
        for variable in env {
            let name = at(variable, "/name").as_str().expect("a name");
            let (file, entry) = &written[name];
            // The file the variable names is one the Secret holds, of the
            // entry its line reads.
            prop_assert!(
                projected
                    .files
                    .iter()
                    .any(|held| held.key == name && held.entry == *entry),
                "{name}"
            );
            if *file {
                prop_assert_eq!(
                    at(variable, "/value"),
                    &atomos_json::json!(format!("/run/secrets/{name}"))
                );
            } else {
                prop_assert_eq!(
                    at(variable, "/valueFrom/secretKeyRef"),
                    &atomos_json::json!({ "name": SECRET, "key": name })
                );
            }
        }
    }
}

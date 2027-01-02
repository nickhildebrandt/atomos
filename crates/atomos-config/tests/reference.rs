// SPDX-License-Identifier: Apache-2.0

//! The reference configuration (M3.8), `docs/schema/reference/`: a project
//! whose files write every field of the schema, each with what it means and
//! its default.
//!
//! Complete by the schema's own types: they are walked as the schema
//! registry describes them beside the reader's types (decision 0320), and
//! never from a list kept by hand -- a machine's file against the type every
//! machine's file is read as, the project's file against the project's -- so
//! a field added to the schema and not to the file of its kind in the
//! reference fails this test. A field the
//! reference writes under a name the schema no longer has is refused as it is
//! read, by `configurations.rs`. The few fields the types read that a file
//! may not write -- a project's test's `on` and `by`, read into the type a
//! machine's test is too, and the keys the language once had whose function
//! left it (`atomos_config::schema::removed`) -- are each shown to be
//! refused, by a file of that kind that writes it. A block that is no
//! setting of an ordinary machine -- debug detail -- is shown on its schema
//! page instead, and in no file of the reference.
//!
//! That the reference passes the check, as `atomos validate` reads it short
//! of the clock and the files on the disk, is the test of every configuration
//! the repository keeps (`configurations.rs`), which reads it with the
//! examples; the clock is this file's: the administrators' keys it shows are
//! a year's, and the acknowledgements given for a while a year's at most,
//! and a test fails a month before the day of each.

mod common;

use std::collections::BTreeSet;
use std::path::Path;

use atomos_config::error::Error;
use atomos_config::project::{self, Project};
use atomos_config::schema::registry::{File, registry};
use atomos_text_location::Span;
use atomos_yaml::events::Event;

use common::refusals::refused_at;

/// Every field a file of `file` writes, as the schema registry walks it:
/// each path's steps.
fn every_field(file: File) -> BTreeSet<Vec<String>> {
    registry()
        .paths(file)
        .iter()
        .map(|path| path.path.split('.').map(str::to_owned).collect())
        .collect()
}

/// The reference, from this crate's directory: a path the affected selection reads,
/// so that a change to it runs this test again (M0.27).
const REFERENCE: &str = "../../docs/schema/reference";

/// The project's blocks that are a machine's own type -- its tests, each a
/// machine's own kind -- whose fields a machine's file writes: the project's
/// file writes of them what is the project's alone, `on` and `machine`.
const A_MACHINE_S_OWN: &[&str] = &["tests"];

/// Every path the reference's files of `kind` write a key at.
fn reference(kind: File) -> BTreeSet<Vec<String>> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join(REFERENCE);
    let mut files: Vec<_> = std::fs::read_dir(&directory)
        .expect("the reference is there")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| match kind {
                    File::Image => name.ends_with(".atomos.yaml"),
                    File::Project => name == project::FILE,
                })
        })
        .collect();
    files.sort();
    assert!(!files.is_empty(), "a file of each kind: {kind:?}");
    let mut out = BTreeSet::new();
    for file in files {
        let text = std::fs::read_to_string(&file).expect("readable");
        let read = atomos_yaml::events::read(&text).unwrap_or_else(|error| {
            panic!(
                "{} does not read: {}",
                file.display(),
                atomos_error::said(&error)
            )
        });
        let tree = Tree::of(&read, &mut 0);
        keys(&tree, &[], &mut out);
    }
    out
}

/// A file read as its keys and nothing else.
#[derive(Debug)]
enum Tree {
    Map(Vec<(String, Tree)>),
    List(Vec<Tree>),
    Scalar,
}

impl Tree {
    /// The node of `read`, the events of a file, from `at`, comments passed
    /// over; `at` moved past it. Its shape alone: a key is its text, and a
    /// scalar whatever it says -- a field's type reads it, and a value of
    /// any kind would refuse a word another reader of YAML types (Q-525).
    fn of(read: &[(Event<'_>, Span)], at: &mut usize) -> Self {
        let next = |at: &mut usize| loop {
            let (event, _) = &read[*at];
            *at += 1;
            if !matches!(event, Event::Comment(_)) {
                return event;
            }
        };
        match next(at) {
            Event::Scalar { .. } => Self::Scalar,
            Event::SequenceStart(_) => {
                let mut items = Vec::new();
                loop {
                    let before = *at;
                    if matches!(next(at), Event::SequenceEnd) {
                        return Self::List(items);
                    }
                    *at = before;
                    items.push(Self::of(read, at));
                }
            }
            Event::MappingStart(_) => {
                let mut entries = Vec::new();
                loop {
                    match next(at) {
                        Event::MappingEnd => return Self::Map(entries),
                        Event::Scalar { text, .. } => {
                            entries.push((text.to_string(), Self::of(read, at)));
                        }
                        other => panic!("a key where {other:?} stands"),
                    }
                }
            }
            other => panic!("a node where {other:?} stands"),
        }
    }
}

/// Every path `tree` writes a key at, below `prefix`.
fn keys(tree: &Tree, prefix: &[String], out: &mut BTreeSet<Vec<String>>) {
    match tree {
        Tree::Map(entries) => {
            for (key, value) in entries {
                let mut path = prefix.to_vec();
                path.push(key.clone());
                keys(value, &path, out);
                out.insert(path);
            }
        }
        Tree::List(entries) => {
            for entry in entries {
                keys(entry, prefix, out);
            }
        }
        Tree::Scalar => {}
    }
}

/// Whether the field at `schema` is a path `written`.
fn writes(written: &BTreeSet<Vec<String>>, schema: &[String]) -> bool {
    written.iter().any(|path| path == schema)
}

/// A field the schema's types read that a file of a kind may not write, and
/// a file of that kind that shows it so.
struct Unwritten {
    /// The kind of file that may not write it.
    kind: File,
    /// The field, and every field below it.
    field: &'static str,
    /// The field the reader refuses it at: `syntax`, where it refuses it
    /// as it reads the file.
    refused: &'static str,
    /// A file of that kind that writes it: a machine's, of the machine
    /// `evidence` of the project below, [`PROJECT`]; or a project's own,
    /// what follows [`PROJECT`].
    text: &'static str,
}

/// The project the files of [`UNWRITTEN`] are machines of.
const PROJECT: &str = "\
name: evidence
domain: evidence.example.com
networks:
  - name: lan
    range: 192.168.10.0/24
    internet: outbound
machines:
  - name: evidence
    instances: one
";

/// The fields the schema's types read and a file of a kind does not write:
/// what a project's test names, in a machine's file, whose tests are its
/// own -- read into the one type a test of either file is; and a key the
/// language once had whose function left it, in any file, refused as it is
/// read with the decision that took it ([`removed`]); and a period of a
/// class of `retention` nothing the project builds keeps yet, refused where
/// it is written (decision 0160); and a pool's `accelerate` and a dataset's
/// `holds` and `zfs`, which nothing builds yet either, refused where they
/// are written until 05-poollayouts and 04-poolproperties build them.
const UNWRITTEN: &[Unwritten] = &[
    Unwritten {
        kind: File::Project,
        field: "retention.personal_detail",
        refused: "retention.personal_detail",
        text: "retention:\n  personal_detail: 7d\n  security_evidence: 90d\n",
    },
    Unwritten {
        kind: File::Project,
        field: "retention.anonymous_aggregates",
        refused: "retention.anonymous_aggregates",
        text: "retention:\n  security_evidence: 90d\n  anonymous_aggregates: 397d\n",
    },
    Unwritten {
        kind: File::Image,
        field: "tests.on",
        refused: "tests.on",
        text: "tests:\n  - name: telnet-closed\n    on: evidence\n    port: tcp/23\n    from: \
               lan\n    holds: false\nnetworks:\n  - network: lan\n",
    },
    Unwritten {
        kind: File::Image,
        field: "tests.by",
        refused: "tests.by",
        text: "tests:\n  - name: telnet-closed\n    by: evidence\n    port: tcp/23\n    \
               holds: false\nnetworks:\n  - network: lan\n",
    },
    Unwritten {
        kind: File::Image,
        field: "postgres",
        refused: "syntax",
        text: "postgres:\n  databases:\n    - name: notes\n",
    },
    Unwritten {
        kind: File::Image,
        field: "tests.postgres",
        refused: "syntax",
        text: "tests:\n  - name: notes\n    postgres: SELECT true\n",
    },
    Unwritten {
        kind: File::Project,
        field: "tests.postgres",
        refused: "syntax",
        text: "tests:\n  - name: notes\n    on: evidence\n    postgres: SELECT true\n",
    },
    Unwritten {
        kind: File::Image,
        field: "tests.logged_by",
        refused: "syntax",
        text: "tests:\n  - name: reloads\n    command: [/usr/bin/true]\n    logged_by: \
               intranet.service\n",
    },
    Unwritten {
        kind: File::Project,
        field: "tests.logged_by",
        refused: "syntax",
        text: "tests:\n  - name: reloads\n    on: evidence\n    command: [/usr/bin/true]\n    \
               logged_by: intranet.service\n",
    },
    Unwritten {
        kind: File::Image,
        field: "firewall.client_groups",
        refused: "syntax",
        text: "firewall:\n  client_groups:\n    - name: printers\n",
    },
    Unwritten {
        kind: File::Image,
        field: "firewall.routes.client_groups",
        refused: "syntax",
        text: "firewall:\n  routes:\n    - from: lan\n      to: wan\n      client_groups: [admins]\n",
    },
    Unwritten {
        kind: File::Project,
        field: "allowances.client_groups",
        refused: "syntax",
        text: "allowances:\n  - name: a.example.net\n    because: one\n    client_groups: \
               [printers]\n",
    },
    Unwritten {
        kind: File::Image,
        field: "journal",
        refused: "syntax",
        text: "journal:\n  keep: 90d\n",
    },
    Unwritten {
        kind: File::Image,
        field: "mounts",
        refused: "syntax",
        text: "mounts:\n  - path: /srv/cache\n    label: cache\n",
    },
    Unwritten {
        kind: File::Image,
        field: "pools.datasets.zfs.dedup",
        refused: "syntax",
        text: "pools:\n  - name: data\n    disks: 2\n    datasets:\n      - name: srv\n        \
               path: /srv\n        zfs:\n          dedup: on\n",
    },
    Unwritten {
        kind: File::Image,
        field: "pools.accelerate",
        refused: "pools.accelerate",
        text: "pools:\n  - name: data\n    disks: 2\n    accelerate:\n      metadata: true\n    \
               datasets:\n      - name: srv\n        path: /srv\n",
    },
    Unwritten {
        kind: File::Image,
        field: "pools.datasets.holds",
        refused: "pools.datasets.holds",
        text: "pools:\n  - name: data\n    disks: 2\n    datasets:\n      - name: srv\n        \
               path: /srv\n        holds: database\n",
    },
    Unwritten {
        kind: File::Image,
        field: "pools.datasets.zfs",
        refused: "pools.datasets.zfs",
        text: "pools:\n  - name: data\n    disks: 2\n    datasets:\n      - name: srv\n        \
               path: /srv\n        zfs:\n          recordsize: 16KiB\n",
    },
    Unwritten {
        kind: File::Project,
        field: "backup.keep",
        refused: "syntax",
        text: "backup:\n  every: 1d\n  keep: 90d\n",
    },
    Unwritten {
        kind: File::Image,
        field: "dyndns.every",
        refused: "syntax",
        text: "dyndns:\n  address_from: https://ip.example.net\n  every: 5min\n",
    },
    Unwritten {
        kind: File::Image,
        field: "dns.feeds_key",
        refused: "syntax",
        text: "dns:\n  feeds_key: vault:feeds\n",
    },
    Unwritten {
        kind: File::Image,
        field: "vault.pin",
        refused: "syntax",
        text: "vault:\n  unlock: tpm\n  pin: false\n",
    },
    // Written on, into the machine `evidence` that [`PROJECT`] ends with.
    Unwritten {
        kind: File::Project,
        field: "machines.physical_access",
        refused: "syntax",
        text: "    physical_access: open\n",
    },
    Unwritten {
        kind: File::Project,
        field: "use",
        refused: "syntax",
        text: "use: commercial\n",
    },
    Unwritten {
        kind: File::Project,
        field: "firewall",
        refused: "syntax",
        text: "firewall:\n  threat_protection: false\n",
    },
    Unwritten {
        kind: File::Project,
        field: "proprietary",
        refused: "syntax",
        text: "proprietary: true\n",
    },
    Unwritten {
        kind: File::Image,
        field: "services.ports",
        refused: "syntax",
        text: "services:\n  - name: web\n    command: [/usr/sbin/nginx]\n    ports: [tcp/80]\n",
    },
    Unwritten {
        kind: File::Project,
        field: "database_clusters.postgresql",
        refused: "syntax",
        text: "database_clusters:\n  - name: notes-db\n    memory: 1GiB\n    postgresql: 18\n    \
               databases:\n      - name: notes\n",
    },
    Unwritten {
        kind: File::Project,
        field: "workloads.availability",
        refused: "workloads.availability",
        text: "workloads:\n  - name: notes\n    image: registry.example.org/notes@sha256:\
               4f1c0e5b0d6a2f3e4c5b6a7d8e9f00112233445566778899aabbccddeeff0011\n    memory: \
               256MiB\n    tolerable_downtime: 4h\n    availability: high\n",
    },
    Unwritten {
        kind: File::Project,
        field: "workloads.own_access",
        refused: "syntax",
        text: "workloads:\n  - name: shop\n    image: registry.example.org/shop@sha256:\
               9e0a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeef\n    \
               own_access: false\n",
    },
];

/// The blocks the reference's files hold out and its schema page shows in
/// their stead, each by the kind of file, the block, and the page's heading
/// over the example that writes it: `diagnostics`, debug detail, which is
/// no setting of an ordinary machine (decision 0352, CONTRIBUTING §12d),
/// and whose day, written as it is and at most 90 days after a build's, a
/// file kept for good cannot hold; and `authorities`, an organisation's
/// own authority, which `validate` and a build refuse until atomos holds
/// every program's check to the project's domain (decision 0391, the
/// coordinator's ruling of 2027-01-02 07:51), so that the reference, which
/// validates, cannot name one.
const SHOWN_APART: &[(File, &str, &str)] = &[
    (File::Image, "diagnostics", "### Detail for a search"),
    (
        File::Project,
        "authorities",
        "## The organisation's own authorities, for its domain alone",
    ),
];

/// Whether a file of `kind` is shown `field` on its schema page alone.
fn shown_apart(kind: File, field: &[String]) -> bool {
    SHOWN_APART
        .iter()
        .any(|(apart, block, _)| *apart == kind && within(field, block))
}

/// Whether `field` is `unwritten` or a field below it.
fn within(field: &[String], unwritten: &str) -> bool {
    let unwritten: Vec<&str> = unwritten.split('.').collect();
    field.len() >= unwritten.len() && field.iter().zip(&unwritten).all(|(a, b)| a == b)
}

/// Whether a file of `kind` may not write `field`.
fn unwritten(kind: File, field: &[String]) -> bool {
    UNWRITTEN
        .iter()
        .any(|unwritten| unwritten.kind == kind && within(field, unwritten.field))
}

/// How the reader says `text`, a file of `kind`: its refusal, or nothing.
fn said(kind: File, text: &str) -> Result<(), Error> {
    // Every choice the evidence leaves out written as recommended, so that
    // what refuses it is the field it shows -- a project's choice written
    // where it does not apply among them.
    let (project_source, machine) = match kind {
        File::Project => (format!("{PROJECT}{text}"), ""),
        File::Image => (PROJECT.to_owned(), text),
    };
    atomos_config::recommended::assembled(
        project::FILE,
        &project_source,
        &[("evidence", "evidence.atomos.yaml", machine)],
    )
    .map(drop)
}

/// The fields of the schema of `kind` the reference does not write, nor
/// shows refused in a file of that kind.
fn missing(kind: File) -> Vec<String> {
    let machines = reference(File::Image);
    let written = reference(kind);
    let shown = |field: &[String]| {
        unwritten(kind, field)
            || shown_apart(kind, field)
            || writes(&written, field)
            // A field of a machine's own block in the project's file:
            // written, where a machine's file writes it.
            || (kind == File::Project
                && A_MACHINE_S_OWN.iter().any(|own| within(field, own))
                && writes(&machines, field))
    };
    every_field(kind)
        .iter()
        // A check's field in a step, `tests.steps.<field>`: the test's own,
        // a step being one check written as a test is -- shown where the
        // test's field is. An act has no test's field and is written in a
        // step.
        .filter(|field| {
            let a_check_s = field.len() > 2 && within(field, "tests.steps");
            !(shown(field) || (a_check_s && shown(&[&field[..1], &field[2..]].concat())))
        })
        .map(|field| field.join("."))
        .collect()
}

#[test]
fn the_reference_writes_every_field_the_schema_reads() {
    let machine = every_field(File::Image);
    let project = every_field(File::Project);
    // The walk reaches every block: a block it could not open would read as
    // a field with nothing below it, and pass.
    for (schema, deep) in [
        (&machine, "pools.datasets.path"),
        (&machine, "firewall.routes.download"),
        (&machine, "networks.pppoe.authentication"),
        (&machine, "variables.working_directory"),
        (&project, "networks.vpn.peers.tunnel"),
        (&project, "recovery.used.confirmed.because"),
        (&project, "variables.parse"),
    ] {
        let deep: Vec<String> = deep.split('.').map(str::to_owned).collect();
        assert!(schema.contains(&deep), "the walk reaches {deep:?}");
    }
    // The fields the project's file and a machine's read alike are one type's.
    for own in A_MACHINE_S_OWN {
        let below = |schema: &BTreeSet<Vec<String>>| -> BTreeSet<Vec<String>> {
            schema
                .iter()
                .filter(|field| within(field, own))
                .cloned()
                .collect()
        };
        assert_eq!(below(&machine), below(&project), "{own} is one type");
    }
    for kind in [File::Image, File::Project] {
        let missing = missing(kind);
        assert!(
            missing.is_empty(),
            "fields of the schema docs/schema/reference/ does not write in a {kind:?} file -- \
             write each, with a comment saying what it means and its default:\n{}",
            missing.join("\n")
        );
    }
}

/// Verifies: decision 0352 (the coordinator's ruling on the review's
/// finding 5). Technique: equivalence-partitioning. Oracle: specification.
///
/// A block shown apart is written by no file of the reference, and by the
/// example under its heading on the schema page, which the documentation's
/// own test reads (`documented.rs`).
#[test]
fn a_block_shown_apart_is_on_its_schema_page_and_in_no_reference_file() {
    let page = std::fs::read_to_string("../../docs/schema/README.md").expect("the schema page");
    for (kind, block, heading) in SHOWN_APART {
        let written: Vec<Vec<String>> = reference(*kind)
            .into_iter()
            .filter(|field| within(field, block))
            .collect();
        assert_eq!(
            written,
            Vec::<Vec<String>>::new(),
            "{block} in the reference"
        );
        let (_, after) = page
            .split_once(&format!("\n{heading}\n"))
            .unwrap_or_else(|| panic!("{heading} on the schema page"));
        let example = after
            .split_once("```yaml\n")
            .and_then(|(_, example)| example.split_once("\n```"))
            .map_or_else(
                || panic!("an example under {heading}"),
                |(example, _)| example,
            );
        assert!(
            example.lines().any(|line| line == format!("{block}:")),
            "{example}"
        );
    }
}

#[test]
fn the_reference_writes_nothing_a_file_may_not() {
    for kind in [File::Image, File::Project] {
        let wrong: Vec<String> = reference(kind)
            .iter()
            .filter(|path| unwritten(kind, path))
            .map(|path| path.join("."))
            .collect();
        assert!(wrong.is_empty(), "{kind:?}: {}", wrong.join("\n"));
    }
}

#[test]
fn every_field_no_file_writes_is_one_the_schema_reads_and_the_reader_refuses() {
    for unwritten in UNWRITTEN {
        assert!(
            every_field(unwritten.kind)
                .iter()
                .any(|field| within(field, unwritten.field)),
            "{} is no field of a {:?} file any more: take it out of UNWRITTEN",
            unwritten.field,
            unwritten.kind
        );
        match said(unwritten.kind, unwritten.text) {
            Err(error) => {
                let words = atomos_error::said(&error);
                assert_eq!(refused_at(&error), unwritten.refused, "{words}");
                // A removed key is refused for itself, with the decision that
                // took it: not for another key of its text read first.
                if unwritten.refused == "syntax" {
                    let key = unwritten.field.rsplit('.').next().unwrap_or_default();
                    let removal = atomos_config::schema::removed::REMOVALS
                        .iter()
                        .find(|removal| removal.key == key)
                        .unwrap_or_else(|| panic!("{key} is no removal"));
                    let opening: String = removal.why.chars().take(40).collect();
                    assert!(words.contains(&opening), "{}: {words}", unwritten.field);
                }
            }
            Ok(()) => panic!("{}: read, not refused", unwritten.field),
        }
    }
}

#[test]
fn a_machine_s_field_the_project_s_file_writes_is_missing_still() {
    // The two kinds apart: `tests.on`, the machine a project's test is of,
    // is read into the type a machine's test is too -- written in the
    // project's file, it does not stand for the machine's.
    let machine = every_field(File::Image);
    let name: Vec<String> = vec!["tests".to_owned(), "on".to_owned()];
    assert!(machine.contains(&name));
    assert!(writes(&reference(File::Project), &name));
    assert!(!writes(&reference(File::Image), &name));
    assert!(unwritten(File::Image, &name));
    assert!(!unwritten(File::Project, &name));
}

#[test]
fn the_reference_s_administrators_keys_are_not_near_their_day() {
    // The keys `atomos admin` wrote are good for a year (Q-389):
    // read as every command reads the project, today, they are reminded of
    // a month before their day and refused past it. Fails as the reminders
    // start, so the reference is blessed again before `atomos validate`
    // refuses it.
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(REFERENCE)
        .join(project::FILE);
    let text = std::fs::read_to_string(&file).expect("readable");
    let read = common::variables::project(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(REFERENCE)
            .as_path(),
        project::FILE,
        &text,
    )
    .expect("the reference reads")
    .project;
    let today = atomos_vault::administrator::Day::today();
    let reminded = atomos_config::schema::administrators::reminders(
        project::FILE,
        &read.administrators,
        today,
        None,
    );
    assert!(
        reminded.as_ref().is_ok_and(Vec::is_empty),
        "the reference's administrators' keys near or past their day: run \
         cargo xtask build golden --package atomos-cli --test admin \
         the_reference_s_administrators_are_those_atomos_admin_writes -- {reminded:?}"
    );
}

/// Every acknowledgement of the reference -- its project's file's and each
/// machine's -- with the file that writes it.
fn acknowledgements() -> Vec<(String, atomos_config::schema::acknowledge::Acknowledgement)> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join(REFERENCE);
    let text = std::fs::read_to_string(directory.join(project::FILE)).expect("readable");
    let resolved =
        common::variables::project(&directory, project::FILE, &text).expect("the reference reads");
    let mut acknowledged: Vec<_> = resolved
        .project
        .acknowledge
        .iter()
        .map(|entry| (project::FILE.to_owned(), entry.clone()))
        .collect();
    for entry in &resolved.project.machines {
        let file = entry.file();
        let source = std::fs::read_to_string(directory.join(&file)).expect("readable");
        let machine = common::variables::machine(&directory, &file, &source, &resolved)
            .expect("the machine reads");
        acknowledged.extend(
            machine
                .acknowledge
                .into_iter()
                .map(|entry| (file.clone(), entry)),
        );
    }
    acknowledged
}

/// The acknowledgements of `acknowledged` given for a while whose finding
/// holds again within a month of `today`: as a key is reminded of from
/// [`REMINDED`] days before the first day it signs nothing (Q-389), an
/// acknowledgement is from as many days before the first day it answers
/// nothing, the day after its last -- each said with its file, its finding
/// and its last day.
///
/// [`REMINDED`]: atomos_config::schema::administrators::REMINDED
fn near_their_last_day(
    acknowledged: &[(String, atomos_config::schema::acknowledge::Acknowledgement)],
    today: atomos_vault::administrator::Day,
) -> Vec<String> {
    acknowledged
        .iter()
        .filter_map(|(file, entry)| {
            let lapses = entry.last_day()?.days_later(1);
            (lapses.number() - today.number() <= atomos_config::schema::administrators::REMINDED)
                .then(|| {
                    format!(
                        "{file}: {} until {}",
                        entry.warning.value,
                        lapses.days_later(-1)
                    )
                })
        })
        .collect()
}

#[test]
fn the_reference_s_acknowledgements_are_not_near_their_day() {
    // An acknowledgement given for a while answers its finding until its
    // last day, and from the day after the finding holds again -- the
    // build of the reference stops on `older-cryptography-excepted`, which
    // must name a day a year ahead at the most (Q-412). Written by hand,
    // its day is moved within that year before it lapses: read today, as
    // every command reads the project, this fails a month before the first
    // lapses, as the administrators' keys' test does before their day.
    let today = atomos_vault::administrator::Day::today();
    let near = near_their_last_day(&acknowledgements(), today);
    assert!(
        near.is_empty(),
        "the reference's acknowledgements near or past their last day on {today}: move each \
         `expires` to a day up to a year ahead (Q-412) -- {near:?}"
    );
}

/// Verifies: REQ-CONFIG-371. Technique: boundary. Oracle: specification.
#[test]
fn an_acknowledgement_is_near_its_day_a_month_before_it_lapses() {
    // On the reference's own days, never today's: the first of its
    // acknowledgements given for a while is not near on the 31st day before
    // it lapses, and is on the 30th.
    let acknowledged = acknowledgements();
    let (file, first) = acknowledged
        .iter()
        .filter_map(|(file, entry)| Some((file, entry.last_day()?)))
        .min_by_key(|(_, on)| *on)
        .expect("an acknowledgement given for a while");
    let lapses = first.days_later(1);
    let month = atomos_config::schema::administrators::REMINDED;
    assert_eq!(
        near_their_last_day(&acknowledged, lapses.days_later(-month - 1)),
        Vec::<String>::new()
    );
    let near = near_their_last_day(&acknowledged, lapses.days_later(-month));
    assert!(
        near.iter()
            .any(|said| said.starts_with(&format!("{file}: "))
                && said.ends_with(&format!(" until {first}"))),
        "{near:?}"
    );
}

#[test]
fn every_machine_of_the_reference_takes_a_version_from_its_owners_alone() {
    // Decision 0096: publishing is `full`'s. What each machine is told of
    // its updates -- whose signature it takes a version under, whose
    // certificate its receiver admits (decision 0098) -- names ada and bert,
    // who hold `full`, and neither carl (`rollout`) nor dora (`diagnostics`,
    // `lock`), though the project admits both.
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join(REFERENCE);
    let text = std::fs::read_to_string(directory.join(project::FILE)).expect("readable");
    let resolved =
        common::variables::project(&directory, project::FILE, &text).expect("the reference reads");
    let read = &resolved.project;
    let machines = read
        .machines
        .iter()
        .map(|entry| {
            let source = std::fs::read_to_string(directory.join(entry.file())).expect("readable");
            let machine = common::variables::machine(&directory, &entry.file(), &source, &resolved)
                .expect("the machine reads");
            (entry, entry.file(), machine)
        })
        .collect();
    let assembled = project::assemble_every(read, project::FILE, machines).expect("assembled");
    assert!(!assembled.is_empty());
    for (entry, _, config) in &assembled {
        let published = config.published.as_ref().expect("told of its updates");
        let names: Vec<&str> = published
            .administrators
            .iter()
            .map(|administrator| administrator.name.as_str())
            .collect();
        assert_eq!(names, ["ada", "bert"], "{}", entry.name.value);
        assert_eq!(
            published.at.line,
            administrators_line(&text),
            "{}",
            entry.name.value
        );
    }
}

/// The line, from one, of the reference's first administrator's name.
fn administrators_line(text: &str) -> u64 {
    let index = text
        .lines()
        .position(|line| line == "  - name: ada")
        .expect("ada is listed");
    u64::try_from(index + 1).expect("a line")
}

/// Whether the administrator `name` of `read`, the reference's project,
/// holds `right` on its machine `machine` (decision 0096), as the
/// configuration answers it: the rights their entry appoints them to
/// (`Project::appointment`), on that machine and at its site
/// (`Grants::on`, `Held::holds`).
fn reference_holds(
    read: &Project,
    name: &str,
    right: atomos_vault::administrator::rights::Right,
    machine: &str,
) -> bool {
    let entry = read
        .administrators
        .iter()
        .find(|entry| entry.name.value == name)
        .expect("listed");
    let at = read
        .machines
        .iter()
        .find(|entry| entry.name.value == machine)
        .expect("a machine of the reference");
    let appointment = read.appointment(project::FILE, entry).expect("appointed");
    let site = read.site_of(project::FILE, at).expect("its site");
    let known_as = at.known_as();
    appointment
        .rights
        .on(atomos_vault::administrator::rights::Place {
            machine: &known_as,
            site: site.map(|site| site.name.value.as_str()),
        })
        .holds(right)
}

#[test]
fn the_reference_s_rights_are_held_where_it_grants_them_or_full() {
    // Decision 0096, asked of the reference's administrators: ada and bert
    // hold `full`, carl `rollout` on the gateway, dora `diagnostics`
    // everywhere and `lock` at berlin -- where the gateway and the desk
    // are, and the branch is not.
    use atomos_vault::administrator::rights::Right;
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(REFERENCE)
        .join(project::FILE);
    let text = std::fs::read_to_string(&file).expect("readable");
    let mut read = common::variables::project(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(REFERENCE)
            .as_path(),
        project::FILE,
        &text,
    )
    .expect("the reference reads")
    .project;
    for owner in ["ada", "bert"] {
        for right in Right::ALL {
            assert!(
                reference_holds(&read, owner, right, "branch"),
                "{owner} {right}"
            );
        }
    }
    assert!(reference_holds(&read, "carl", Right::Rollout, "gateway"));
    assert!(!reference_holds(&read, "carl", Right::Rollout, "branch"));
    assert!(!reference_holds(&read, "carl", Right::Full, "gateway"));
    assert!(!reference_holds(&read, "carl", Right::Lock, "gateway"));
    assert!(reference_holds(&read, "dora", Right::Diagnostics, "branch"));
    assert!(reference_holds(&read, "dora", Right::Lock, "desk"));
    assert!(!reference_holds(&read, "dora", Right::Lock, "branch"));
    assert!(!reference_holds(&read, "dora", Right::Rollout, "desk"));
    // A list the project's check would refuse appoints nobody: a right the
    // catalogue lacks.
    let dora = read
        .administrators
        .iter_mut()
        .find(|entry| entry.name.value == "dora")
        .expect("dora");
    dora.rights[0].right.value = "everything".to_owned();
    let dora = read
        .administrators
        .iter()
        .find(|entry| entry.name.value == "dora")
        .expect("dora");
    assert!(read.appointment(project::FILE, dora).is_err());
}

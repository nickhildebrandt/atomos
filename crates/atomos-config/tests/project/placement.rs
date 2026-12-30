// SPDX-License-Identifier: Apache-2.0

//! Where a managed project's builds and tests run (roadmap M9.35): a pool's
//! `holds`, a set of words, and the one placement model that recommends the
//! machine for each -- each test traced to the decision it holds: Q-472
//! (builds and tests on machines assigned by hand), Q-511 (the plane and
//! its model), decision 0282 (one shape, a set) -- its technique named.

use std::fmt::Write as _;

use atomos_config::error::Error;
use atomos_config::project::placement::{self, Placement};
use atomos_config::project::{self, Entry, ImageFile, Project};
use atomos_config::recommended;
use atomos_config::schema::storage::Holds;
use proptest::prelude::*;

/// A managed office: `gw` serves `hall` and the internet reaches it on
/// `wan`, where the plane runs; `nas` and `desk` stand on `hall`; and
/// `desks`, a class. Its machines' files are each test's own.
const OFFICE: &str = "name: office\ndomain: home.arpa\nnetworks:\n  - name: hall\n    range: \
                      192.168.40.0/24\n    vlan: 40\n  - name: wan\n    internet: \
                      exposed\nmachines:\n  - name: gw\n    instances: one\n  - name: nas\n    \
                      instances: one\n  - name: desks\n    instances: many\nplane: gw\n";

/// `gw`'s file: it serves `hall`, and goes out by `wan`.
const GW: &str = "vault:\n  unlock: passphrase\nnetworks:\n  - network: hall\n    role: \
                  provider\n  - network: wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n";

/// A file on `hall` with one pool, `tank`, whose `holds` is `holds` -- a
/// line, or nothing.
fn tank_on_hall(holds: &str) -> String {
    format!(
        "networks:\n  - network: hall\npools:\n  - name: tank\n    disks: 2\n{holds}    \
         datasets:\n      - name: srv\n        path: /srv\n"
    )
}

/// The office, `nas` and `desks` of the files given, assembled as the tests'
/// helper assembles a project: every choice they leave out written as
/// recommended.
fn hall_office(nas: &str, desks: &str) -> Result<Vec<atomos_config::schema::Config>, Error> {
    recommended::by_name(OFFICE, &[("gw", GW), ("nas", nas), ("desks", desks)])
}

/// The line and the problem of the refusal of `assembled`, which is to be
/// one.
fn refused_line_and_problem(
    assembled: Result<Vec<atomos_config::schema::Config>, Error>,
) -> (u64, String) {
    match assembled {
        Err(Error::Invalid(invalid)) => (invalid.location.line, invalid.problem),
        Err(other) => panic!("refused otherwise: {}", atomos_error::said(&other)),
        Ok(_) => panic!("taken"),
    }
}

/// Verifies: REQ-PLANE-25. Technique: partition. Oracle: specification.
#[test]
fn a_pool_holds_a_set_of_its_four_words_each_written_once() {
    // Partition over the words and their shape (decision 0282 S1, S4):
    // builds and tests alone, together, beside a word of before; the same
    // word twice; a word the set has not; and one word written bare, which
    // is a second shape.
    for (holds, held) in [
        ("    holds: [builds]\n", &[Holds::Builds][..]),
        ("    holds: [tests]\n", &[Holds::Tests][..]),
        (
            "    holds: [tests, builds]\n",
            &[Holds::Builds, Holds::Tests][..],
        ),
    ] {
        let assembled = hall_office(&tank_on_hall(holds), "")
            .unwrap_or_else(|error| panic!("{holds}: {}", atomos_error::said(&error)));
        let nas = &assembled[1].pools[0];
        for word in [Holds::Backups, Holds::State, Holds::Builds, Holds::Tests] {
            assert_eq!(nas.holds(word), held.contains(&word), "{holds}{word:?}");
        }
        assert_eq!(nas.held().len(), held.len(), "{holds}");
    }
    // The same word twice: refused at the second, on its line.
    let (line, problem) = refused_line_and_problem(hall_office(
        &tank_on_hall("    holds: [builds, builds]\n"),
        "",
    ));
    assert_eq!((line, problem.as_str()), (6, "the same word twice"));
    // A list of nothing: refused, as no `holds` says it already.
    let (line, problem) =
        refused_line_and_problem(hall_office(&tank_on_hall("    holds: []\n"), ""));
    assert_eq!((line, problem.as_str()), (6, "a list of nothing"));
    // A word the set has not, and one written bare: refused by the reader.
    for holds in ["    holds: [cache]\n", "    holds: builds\n"] {
        assert!(
            matches!(
                project::image("nas.atomos.yaml", &tank_on_hall(holds)),
                Err(Error::Parse { .. })
            ),
            "{holds}"
        );
    }
}

/// Verifies: REQ-PLANE-26. Technique: partition. Oracle: specification.
#[test]
fn builds_and_tests_are_refused_at_the_word_in_an_image_project_and_on_a_class() {
    // Partition over the project's kind and the machine's instances: in a
    // managed project on a single machine, taken; on a class there,
    // refused; in an image project, refused, each word alone.
    let taken = hall_office(&tank_on_hall("    holds: [builds, tests]\n"), "")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(taken[1].pools[0].holds(Holds::Builds) && taken[1].pools[0].holds(Holds::Tests));
    for word in ["builds", "tests"] {
        let line = format!("    holds: [{word}]\n");
        let (at, problem) = refused_line_and_problem(hall_office("", &tank_on_hall(&line)));
        assert_eq!((at, problem), (6, format!("{word} on a class")));
        let image = "name: home\nmachines:\n  - name: nas\n    instances: one\n";
        let (at, problem) = refused_line_and_problem(recommended::by_name(
            image,
            &[(
                "nas",
                &tank_on_hall(&line).replace("networks:\n  - network: hall\n", ""),
            )],
        ));
        assert_eq!((at, problem), (4, format!("{word} in an image project")));
        // A machine's file read alone is an image project's machine, and
        // the refusal says so.
        match project::alone(
            "nas.atomos.yaml",
            "nas",
            &tank_on_hall(&line).replace("networks:\n  - network: hall\n", ""),
        ) {
            Err(Error::Invalid(refused)) => {
                assert_eq!(
                    (refused.location.line, refused.problem.clone()),
                    (4, format!("{word} in an image project"))
                );
                assert!(
                    refused.remedy.contains("no project beside it"),
                    "{}",
                    refused.remedy
                );
            }
            Err(other) => panic!("refused otherwise: {}", atomos_error::said(&other)),
            Ok(_) => panic!("taken"),
        }
    }
}

/// A project of single machines, each by its name with its file, and a
/// class -- what the placement model chooses among.
struct Placing {
    project: Project,
    files: Vec<(String, ImageFile)>,
}

impl Placing {
    fn of(machines: &[(&str, &str)]) -> Self {
        let mut text = "name: plant\nsites:\n  - name: here\n    timezone: UTC\n    people: 3\n\
                        networks:\n  - name: wan\n    internet: exposed\n  - name: lan\n    \
                        range: 192.168.10.0/24\nmachines:\n"
            .to_owned();
        for (name, _) in machines {
            writeln!(text, "  - name: {name}\n    instances: one")
                .expect("a string takes every write");
        }
        text.push_str("  - name: desks\n    instances: many\n");
        let project = project::read(project::FILE, &text)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut files: Vec<(String, ImageFile)> = machines
            .iter()
            .map(|(name, source)| {
                let path = format!("{name}.atomos.yaml");
                let file = project::image(&path, source)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                (path, file)
            })
            .collect();
        // A class with a pool, the best of all by every fact: never a
        // candidate.
        files.push((
            "desks.atomos.yaml".to_owned(),
            project::image("desks.atomos.yaml", POOLED).expect("it reads"),
        ));
        Self { project, files }
    }

    fn files(&self) -> Vec<(&Entry, &str, &ImageFile)> {
        self.project
            .machines
            .iter()
            .zip(&self.files)
            .map(|(entry, (path, file))| (entry, path.as_str(), file))
            .collect()
    }

    fn best(&self, placement: Placement) -> Option<String> {
        placement::best(&self.project, &self.files(), placement, None)
    }
}

/// The facts the model reads, each by a file that has it and a pool.
const POOLED: &str = "networks:\n  - network: lan\nsleep: never\npools:\n  - name: tank\n    \
                      disks: 1\n";
const ROUTER: &str = "networks:\n  - network: wan\n  - network: lan\n    role: provider\npools:\n  \
                      - name: tank\n    disks: 1\n";
const DESK: &str = "networks:\n  - network: lan\nsleep: never\ndesktop:\n  users: [ada]\npools:\n  \
                    - name: tank\n    disks: 1\n";
const SLEEPS: &str = "networks:\n  - network: lan\nsleep: allowed\npools:\n  - name: tank\n    \
                      disks: 1\n";
const VIRTUAL: &str = "target: vm\nnetworks:\n  - network: lan\nsleep: never\npools:\n  - name: \
                       tank\n    disks: 1\n    capacity: 8GiB\n";
const MIRRORED: &str = "networks:\n  - network: lan\nsleep: never\npools:\n  - name: tank\n    \
                        disks: 2\n";
const UNWRITTEN: &str = "networks:\n  - network: lan\npools:\n  - name: tank\n    disks: 1\n";
const POOLLESS: &str = "networks:\n  - network: lan\nsleep: never\n";

/// Verifies: REQ-PLANE-28. Technique: decision-table. Oracle: specification.
#[test]
fn builds_and_tests_go_off_the_perimeter_then_from_a_desk_then_awake_and_tests_on_hardware() {
    // The model's order for builds and tests, each fact the decider between
    // two machines equal in the ones before it, and the first written among
    // equals; both placed alike but for a virtual machine's `/dev/kvm`,
    // which a test's machines need and a build does not (decision 0056 as
    // amended 2026-12-30).
    for placement in [Placement::Builds, Placement::Tests] {
        let best = |machines: &[(&str, &str)]| Placing::of(machines).best(placement);
        assert_eq!(
            best(&[("gw", ROUTER), ("nas", SLEEPS)]).as_deref(),
            Some("nas")
        );
        assert_eq!(
            best(&[("desk", DESK), ("nas", SLEEPS)]).as_deref(),
            Some("nas")
        );
        assert_eq!(
            best(&[("sleepy", SLEEPS), ("vm", VIRTUAL)]).as_deref(),
            Some("vm")
        );
        assert_eq!(
            best(&[("vm", VIRTUAL), ("nas", POOLED)]).as_deref(),
            Some(if placement == Placement::Tests {
                "nas"
            } else {
                "vm"
            })
        );
        assert_eq!(
            best(&[("one", POOLED), ("two", POOLED)]).as_deref(),
            Some("one")
        );
        // A redundant pool is the plane's fact alone: equal here.
        assert_eq!(
            best(&[("one", POOLED), ("two", MIRRORED)]).as_deref(),
            Some("one")
        );
        // Only a machine with a pool carries them, whatever else it has;
        // with none, nothing is placed -- the class with its pool is none.
        assert_eq!(
            best(&[("bare", POOLLESS), ("gw", ROUTER)]).as_deref(),
            Some("gw")
        );
        assert_eq!(best(&[("bare", POOLLESS)]), None);
        // A machine that writes no `sleep` and provides nothing is
        // recommended `sleep: allowed`, and ranks as one that writes it;
        // the one the plane runs on provides it, and never sleeps.
        assert_eq!(
            best(&[("quiet", UNWRITTEN), ("awake", POOLED)]).as_deref(),
            Some("awake")
        );
        let quiet = Placing::of(&[("quiet", UNWRITTEN), ("awake", POOLED)]);
        assert_eq!(
            placement::best(&quiet.project, &quiet.files(), placement, Some("quiet")).as_deref(),
            Some("quiet")
        );
    }
    // The plane needs no pool, and does count the redundant one.
    let plane = Placing::of(&[("bare", POOLLESS), ("mirrored", MIRRORED)]);
    assert_eq!(plane.best(Placement::Plane).as_deref(), Some("mirrored"));
    let alone = Placing::of(&[("bare", POOLLESS)]);
    assert_eq!(alone.best(Placement::Plane).as_deref(), Some("bare"));
}

/// Each of the facts' files, in the model's order for tests and for
/// builds, best first: the ranks of the oracle, equal ranks equal -- a
/// virtual machine's nested `/dev/kvm` weighing for tests alone.
const RANKED: [(&str, u8, u8); 6] = [
    (POOLED, 0, 0),
    (MIRRORED, 0, 0),
    (VIRTUAL, 1, 0),
    (SLEEPS, 2, 1),
    (DESK, 3, 2),
    (ROUTER, 4, 3),
];

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PLANE-28. Technique: metamorphic. Oracle: specification.
    #[test]
    fn the_choice_follows_the_facts_never_the_names_and_a_better_machine_takes_it(
        facts in proptest::collection::vec(0..RANKED.len(), 1..5),
        better in 0..RANKED.len(),
        tests in proptest::bool::ANY,
    ) {
        // Renaming every machine moves the choice with its facts; and a
        // machine added that ranks better than the choice takes it, while
        // one that ranks no better leaves it where it was -- for tests and
        // for builds, each by its own order.
        let (placement, rank): (Placement, fn(usize) -> u8) = if tests {
            (Placement::Tests, |fact: usize| RANKED[fact].1)
        } else {
            (Placement::Builds, |fact: usize| RANKED[fact].2)
        };
        let named = |prefix: &str| -> Vec<(String, &str)> {
            facts
                .iter()
                .enumerate()
                .map(|(index, fact)| (format!("{prefix}{index}"), RANKED[*fact].0))
                .collect()
        };
        let choose = |machines: &[(String, &str)]| -> Option<String> {
            let borrowed: Vec<(&str, &str)> =
                machines.iter().map(|(name, file)| (name.as_str(), *file)).collect();
            Placing::of(&borrowed).best(placement)
        };
        let first = choose(&named("a")).expect("a machine with a pool");
        let second = choose(&named("b")).expect("a machine with a pool");
        prop_assert_eq!(&first[1..], &second[1..]);
        // The oracle's rank of the choice: the least of the ranks, first
        // written among equals.
        let ranks: Vec<u8> = facts.iter().map(|fact| rank(*fact)).collect();
        let least = *ranks.iter().min().expect("one at least");
        let at = ranks.iter().position(|rank| *rank == least).expect("the least");
        prop_assert_eq!(&first, &format!("a{at}"));
        let mut added = named("a");
        added.push(("new".to_owned(), RANKED[better].0));
        let after = choose(&added).expect("a machine with a pool");
        if rank(better) < least {
            prop_assert_eq!(after, "new");
        } else {
            prop_assert_eq!(after, first);
        }
    }
}

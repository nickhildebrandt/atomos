// SPDX-License-Identifier: Apache-2.0

//! How a recorded program is run: in a network of its own, as every test
//! is (CONTRIBUTING §5d rule 33), or on the machine's, as
//! `ci/machine-bound.tsv` lists a test that needs the machine itself -- its
//! other users, its set-user-ID programs, its own cards -- with why.
//!
//! A binary listed whole runs on the machine's network; one listed by some
//! of its tests runs without them in a network of its own, and with those
//! of them its arguments ask for (libtest's rules, [`asked`]), where any,
//! alone on the machine's. A program is known by its crate and its file's
//! name ([`program_name`]), not by its kind: a crate's library and a binary
//! of one name are one program here.

use std::path::{Path, PathBuf};

use super::recorded::Recorded;

/// libtest's options that take a value, as its own parser knows them: the
/// word after one is no test's name.
const VALUED_OPTIONS: [&str; 7] = [
    "--skip",
    "--test-threads",
    "--logfile",
    "--format",
    "--color",
    "-Z",
    "--shuffle-seed",
];

/// The network a program runs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Network {
    /// A user and a network namespace of its own, the loopback alone.
    Own,
    /// The machine's: where a program runs that names none.
    #[default]
    Machine,
}

impl Network {
    /// Every network, in the order the command line lists them.
    pub const ALL: [Self; 2] = [Self::Own, Self::Machine];

    /// The word a step's line and the command line say it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Own => "own",
            Self::Machine => "machine",
        }
    }

    /// The network `word` says.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|network| network.word() == word)
    }
}

// `--network` names a network by its word (`own`, `machine`): the tree's
// words, in the order of `Network::ALL`, each `Network::word`, which a test
// holds.
impl atomos_arguments::Choice for Network {
    const NAMES: &'static [&'static [&'static str]] = &atomos_task_grammar::programs::NETWORKS;
    const VALUES: &'static [Self] = &Self::ALL;
}

/// What the list says of one binary.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Bound {
    /// The whole binary.
    Whole,
    /// These tests of it, by their full names.
    Tests(Vec<String>),
}

/// The list read: each binary named, by its crate and its target as cargo
/// names it (`<kind>/<name>`), and what of it needs the machine, in the
/// order the list first names each -- the order a program's skips and its
/// tests on the machine's network are handed in, and so its key.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MachineBound(Vec<((String, String), Bound)>);

atomos_error::error! {
    /// Why the list could not be read.
    #[derive(Debug)]
    pub enum Error {
        /// It could not be read.
        #[error("{} could not be read", path.display())]
        Unread {
            /// The list.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// A row out of the list's form: each says its crate, its target, a
        /// test or `*`, and why -- a test needs the machine for a reason, or
        /// not at all.
        #[error("{} holds a row out of its form", path.display())]
        Row {
            /// The list.
            path: PathBuf,
            /// The row and what is wrong with it.
            #[source]
            source: atomos_tsv::Refused,
        },
        /// Its header does not declare the columns its rows are read by.
        #[error("{} does not declare the columns its rows are read by", path.display())]
        Undeclared {
            /// The list.
            path: PathBuf,
            /// What it declares instead.
            #[source]
            source: atomos_tsv::Undeclared,
        },
    }
}

/// The columns of a row of the list, as its header declares them.
const MACHINE_BOUND_FORM: atomos_tsv::Form<4> =
    atomos_tsv::Form::new(["crate", "target", "test", "why"]);

/// How one program is run: its arguments, in a network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// What it is handed.
    pub arguments: Vec<String>,
    /// Where.
    pub network: Network,
}

impl MachineBound {
    /// The list at `path`.
    ///
    /// # Errors
    ///
    /// Where it cannot be read, a row is out of its form -- says no why,
    /// say -- or its header declares other columns.
    pub fn read(path: &Path) -> Result<Self, Error> {
        let text = std::fs::read_to_string(path).map_err(|source| Error::Unread {
            path: path.to_owned(),
            source,
        })?;
        let mut bound: Vec<((String, String), Bound)> = Vec::new();
        for row in MACHINE_BOUND_FORM.rows(&text) {
            let [crate_name, target, named, _why] = row
                .map_err(|source| Error::Row {
                    path: path.to_owned(),
                    source,
                })?
                .values;
            let named = named.to_owned();
            let key = (crate_name.to_owned(), target.to_owned());
            let at = bound.iter().position(|(listed, _)| *listed == key);
            let at = at.unwrap_or_else(|| {
                bound.push((key, Bound::Tests(Vec::new())));
                bound.len() - 1
            });
            let entry = &mut bound[at].1;
            if named == "*" {
                *entry = Bound::Whole;
            } else if let Bound::Tests(tests) = entry {
                tests.push(named);
            }
        }
        MACHINE_BOUND_FORM
            .declared(&text)
            .map_err(|source| Error::Undeclared {
                path: path.to_owned(),
                source,
            })?;
        Ok(Self(bound))
    }

    /// How `recorded` is run: a run each ([`Run`]), as the module says.
    #[must_use]
    pub fn runs(&self, recorded: &Recorded) -> Vec<Run> {
        let arguments = &recorded.arguments;
        let crate_name = recorded
            .environment
            .get("CARGO_PKG_NAME")
            .map_or("-", String::as_str);
        let name = program_name(&recorded.program);
        let mut tests = Vec::new();
        for ((listed, target), bound) in &self.0 {
            let target_name = target
                .split_once('/')
                .map_or(target.as_str(), |(_, name)| name);
            if listed == crate_name && target_name.replace('-', "_") == name {
                match bound {
                    Bound::Whole => {
                        return vec![Run {
                            arguments: arguments.clone(),
                            network: Network::Machine,
                        }];
                    }
                    Bound::Tests(named) => tests.extend(named.iter().cloned()),
                }
            }
        }
        if tests.is_empty() {
            return vec![Run {
                arguments: arguments.clone(),
                network: Network::Own,
            }];
        }
        let mut without = arguments.clone();
        for test in &tests {
            without.push("--skip".to_owned());
            without.push(test.clone());
        }
        let mut runs = vec![Run {
            arguments: without,
            network: Network::Own,
        }];
        let chosen = asked(arguments, &tests);
        if !chosen.is_empty() {
            // The rest of the arguments -- `--ignored` and the like -- kept;
            // the tests named whole in place of the names and skips that
            // chose them.
            let mut kept = Vec::new();
            let mut words = arguments.iter();
            while let Some(word) = words.next() {
                if word == "--skip" {
                    words.next();
                } else if word.starts_with("--skip=") {
                } else if VALUED_OPTIONS.contains(&word.as_str()) {
                    kept.push(word.clone());
                    kept.push(words.next().cloned().unwrap_or_default());
                } else if word != "--exact" && word.starts_with('-') {
                    kept.push(word.clone());
                }
            }
            kept.extend(chosen);
            kept.push("--exact".to_owned());
            runs.push(Run {
                arguments: kept,
                network: Network::Machine,
            });
        }
        runs
    }
}

/// The name of the target a test program was built from, as its file says
/// it: the file's name without cargo's hash, `-` read as `_`, as cargo
/// writes a target's name into a file's.
#[must_use]
pub fn program_name(program: &str) -> String {
    stem(program).replace('-', "_")
}

/// A program's file name without cargo's hash: what is before the last
/// `-`, where what follows it is lower-case hexadecimal.
#[must_use]
pub fn stem(program: &str) -> &str {
    let name = program.rsplit('/').next().unwrap_or(program);
    match name.rsplit_once('-') {
        Some((stem, tail))
            if !stem.is_empty()
                && tail
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')) =>
        {
            stem
        }
        _ => name,
    }
}

/// Those of `tests`, full names, that libtest runs when handed
/// `arguments`: every test where they name none, else each a name matches
/// -- a part of it, or the whole with `--exact` -- and none that a `--skip`
/// matches the same way.
#[must_use]
pub fn asked(arguments: &[String], tests: &[String]) -> Vec<String> {
    let exact = arguments.iter().any(|word| word == "--exact");
    let mut names = Vec::new();
    let mut skips = Vec::new();
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        if word == "--skip" {
            skips.push(words.next().map_or("", String::as_str));
        } else if let Some(skip) = word.strip_prefix("--skip=") {
            skips.push(skip);
        } else if VALUED_OPTIONS.contains(&word.as_str()) {
            words.next();
        } else if !word.starts_with('-') {
            names.push(word.as_str());
        }
    }
    let matches = |name: &str, test: &str| {
        if exact {
            name == test
        } else {
            test.contains(name)
        }
    };
    tests
        .iter()
        .filter(|test| {
            (names.is_empty() || names.iter().any(|name| matches(name, test)))
                && !skips.iter().any(|skip| matches(skip, test))
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{Error, MachineBound, Network, Run, asked, program_name, stem};
    use crate::programs::recorded::Recorded;

    /// Verifies: M3.221, the command line names a network by the word a
    /// step's line writes: the tree's words of the networks are each
    /// network's, in the order of `Network::ALL`. Technique: the whole
    /// domain. Oracle: [`Network::word`].
    #[test]
    fn the_command_line_s_networks_are_the_steps_own() {
        let words: Vec<&str> = Network::ALL.into_iter().map(Network::word).collect();
        assert_eq!(words, atomos_task_grammar::programs::NETWORK_WORDS);
    }

    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    fn probe(arguments: &[&str]) -> Recorded {
        Recorded::new(
            "/build/debug/deps/probe-0123abcd".to_owned(),
            words(arguments),
            "/".to_owned(),
            BTreeMap::from([("CARGO_PKG_NAME".to_owned(), "planted".to_owned())]),
        )
    }

    /// The list's header, which declares its columns.
    const HEADER: &str = "# kind: data\n# columns:\tcrate\ttarget\ttest\twhy\n";

    /// The list of `text`'s rows, under its header.
    fn list(text: &str) -> MachineBound {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("machine-bound.tsv");
        std::fs::write(&path, format!("{HEADER}{text}")).expect("the list written");
        MachineBound::read(&path).expect("the list read")
    }

    fn run(arguments: &[&str], network: Network) -> Run {
        Run {
            arguments: words(arguments),
            network,
        }
    }

    /// Verifies: REQ-CI-613. Technique: partition. Oracle: specification.
    /// The list's kinds of row and libtest's ways of asking -- by part, whole,
    /// skipped, by another name -- against libtest's documented matching.
    #[test]
    fn a_program_runs_in_its_own_network_but_what_the_list_binds_to_the_machine() {
        let whole = list("# a comment\n\nplanted\ttest/probe\t*\tneeds the machine\n");
        let one = list("planted\ttest/probe\tfirst\tneeds the machine\n");
        let none = MachineBound::default();
        assert_eq!(none.runs(&probe(&[])), vec![run(&[], Network::Own)]);
        assert_eq!(
            whole.runs(&probe(&["a"])),
            vec![run(&["a"], Network::Machine)]
        );
        for (arguments, wanted) in [
            (
                &[][..],
                vec![
                    run(&["--skip", "first"], Network::Own),
                    run(&["first", "--exact"], Network::Machine),
                ],
            ),
            (
                &["second"],
                vec![run(&["second", "--skip", "first"], Network::Own)],
            ),
            (
                &["--ignored", "fir"],
                vec![
                    run(&["--ignored", "fir", "--skip", "first"], Network::Own),
                    run(&["--ignored", "first", "--exact"], Network::Machine),
                ],
            ),
            (
                &["fir", "--exact"],
                vec![run(&["fir", "--exact", "--skip", "first"], Network::Own)],
            ),
            (
                &["--skip", "second"],
                vec![
                    run(&["--skip", "second", "--skip", "first"], Network::Own),
                    run(&["first", "--exact"], Network::Machine),
                ],
            ),
            (
                &["--skip", "fir"],
                vec![run(&["--skip", "fir", "--skip", "first"], Network::Own)],
            ),
            (
                &["--test-threads", "1", "--skip=x", "first"],
                vec![
                    run(
                        &[
                            "--test-threads",
                            "1",
                            "--skip=x",
                            "first",
                            "--skip",
                            "first",
                        ],
                        Network::Own,
                    ),
                    run(
                        &["--test-threads", "1", "first", "--exact"],
                        Network::Machine,
                    ),
                ],
            ),
        ] {
            assert_eq!(one.runs(&probe(arguments)), wanted, "{arguments:?}");
        }
        // A whole row after a test's binds the whole binary.
        let both = list(
            "planted\ttest/probe\tfirst\twhy\nplanted\ttest/probe\t*\twhy\nplanted\ttest/probe\tsecond\twhy\n",
        );
        assert_eq!(both.runs(&probe(&[])), vec![run(&[], Network::Machine)]);
        // Two targets of one name, bound by a test each: skipped, and run
        // on the machine, in the order the list names them.
        let two = list("planted\ttest/probe\tsecond\twhy\nplanted\tlib/probe\tfirst\twhy\n");
        assert_eq!(
            two.runs(&probe(&[])),
            vec![
                run(&["--skip", "second", "--skip", "first"], Network::Own),
                run(&["second", "first", "--exact"], Network::Machine),
            ]
        );
        // Another crate's binary of the name is not bound.
        let other = list("other\ttest/probe\t*\twhy\n");
        assert_eq!(other.runs(&probe(&[])), vec![run(&[], Network::Own)]);
    }

    /// Verifies: REQ-CI-613. Technique: partition. Oracle: specification.
    /// A row without its why, and a list that is not there: the list's header.
    #[test]
    fn a_row_without_a_why_and_a_list_that_is_not_there_are_refused() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("machine-bound.tsv");
        std::fs::write(&path, format!("{HEADER}planted\ttest/probe\t*\n"))
            .expect("the list written");
        let refused = MachineBound::read(&path).expect_err("a row without its why");
        assert!(matches!(
            &refused,
            Error::Row {
                source: atomos_tsv::Refused { line: 3, .. },
                ..
            }
        ));
        assert!(
            atomos_error::said(&refused)
                .ends_with("line 3 has no column `why`: write it, a tab before it"),
            "{refused:?}"
        );
        // A list whose header declares other columns than its rows are
        // read by.
        std::fs::write(
            &path,
            "# kind: data\n# columns:\tcrate\ttarget\twhy\nplanted\ttest/probe\t*\twhy\n",
        )
        .expect("the list written");
        assert!(matches!(
            MachineBound::read(&path),
            Err(Error::Undeclared { .. })
        ));
        assert!(matches!(
            MachineBound::read(&directory.path().join("none")),
            Err(Error::Unread { .. })
        ));
        assert_eq!(Network::of("own"), Some(Network::Own));
        assert_eq!(Network::of(Network::Machine.word()), Some(Network::Machine));
        assert_eq!(Network::of("world"), None);
    }

    /// Verifies: REQ-CI-613. Technique: boundary. Oracle: specification.
    /// A hash, no hash, an upper-case tail, a dash alone: cargo's naming of
    /// its outputs.
    #[test]
    fn a_program_is_known_by_its_file_s_name_without_cargo_s_hash() {
        assert_eq!(
            program_name("/build/debug/deps/take_away-0123abcd"),
            "take_away"
        );
        assert_eq!(
            program_name("/build/debug/deps/atomos-cli-89ab"),
            "atomos_cli"
        );
        assert_eq!(program_name("/build/debug/atomos-cli"), "atomos_cli");
        assert_eq!(stem("probe-ABCD"), "probe-ABCD");
        assert_eq!(stem("-0123"), "-0123");
        assert_eq!(stem("probe"), "probe");
    }

    /// Verifies: REQ-CI-613. Technique: partition. Oracle: specification.
    /// Libtest's filter, as its documentation states it.
    #[test]
    fn the_tests_asked_are_those_libtest_runs() {
        let tests = words(&["a::first", "a::second", "b::first"]);
        assert_eq!(asked(&[], &tests), tests);
        assert_eq!(
            asked(&words(&["first"]), &tests),
            words(&["a::first", "b::first"])
        );
        assert_eq!(
            asked(&words(&["a::first", "--exact"]), &tests),
            words(&["a::first"])
        );
        assert_eq!(
            asked(&words(&["--skip", "a::"]), &tests),
            words(&["b::first"])
        );
        assert_eq!(asked(&words(&["--skip"]), &tests), Vec::<String>::new());
        assert_eq!(asked(&words(&["--format", "first"]), &tests), tests);
    }

    /// Verifies: REQ-CI-613. Technique: scenario. Oracle: invariant.
    /// The repository's own list against the steps that run each listed
    /// target: the L1-L2 step, which names no test, and each oracle step of
    /// the target's crate, which asks `--ignored` and the filter
    /// `ci/oracles.tsv` gives it (`ci/legacy.sh`, `ORACLE_ARGUMENTS`). In
    /// each, every test a row names is skipped in the network of the
    /// program's own, and those the step asks run alone on the machine's;
    /// a binary listed whole runs there whole.
    #[test]
    fn every_listed_test_a_step_asks_runs_on_the_machine_s_network_and_no_other() {
        // A target by its crate and name, and the tests its rows name: none
        // where it is listed whole.
        type Target = ((String, String), Option<Vec<String>>);
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ci/machine-bound.tsv");
        let groups = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ci/oracles.tsv");
        let listed = MachineBound::read(&path).expect("the repository's list read");
        let groups = std::fs::read_to_string(&groups).expect("the oracle groups read");
        let declaration =
            atomos_tsv::list::declaration(&groups, &["crate", "programs", "[filter:]", "why"])
                .expect("the oracle groups declared");
        let (oracles, misread) = atomos_tsv::list::rows(&groups, &declaration);
        assert_eq!(misread, Vec::new(), "the oracle groups read");
        let text = std::fs::read_to_string(&path).expect("the repository's list read");
        let mut targets: Vec<Target> = Vec::new();
        for row in super::MACHINE_BOUND_FORM.rows(&text) {
            let row = row.expect("a row").values.map(str::to_owned);
            let key = (row[0].clone(), row[1].clone());
            let at = targets.iter().position(|(listed, _)| *listed == key);
            let at = at.unwrap_or_else(|| {
                targets.push((key, Some(Vec::new())));
                targets.len() - 1
            });
            if row[2] == "*" {
                targets[at].1 = None;
            } else {
                // A test named after the whole binary was listed is in it.
                targets[at]
                    .1
                    .iter_mut()
                    .for_each(|tests| tests.push(row[2].clone()));
            }
        }
        assert!(!targets.is_empty(), "the list names no target");
        for ((crate_name, target), tests) in &targets {
            let name = target
                .split_once('/')
                .map_or(target.as_str(), |(_, name)| name);
            let mut cases = vec![(Vec::new(), None)];
            for oracle in oracles.iter().filter(|oracle| oracle.first == *crate_name) {
                if let Some(filter) = oracle
                    .keyed
                    .iter()
                    .find_map(|field| field.strip_prefix("filter: "))
                {
                    cases.push((words(&["--ignored", filter]), Some(filter)));
                }
            }
            for (arguments, filter) in cases {
                let recorded = Recorded::new(
                    format!("/build/debug/deps/{name}-0123abcd"),
                    arguments.clone(),
                    "/".to_owned(),
                    BTreeMap::from([("CARGO_PKG_NAME".to_owned(), crate_name.clone())]),
                );
                let runs = listed.runs(&recorded);
                let Some(tests) = tests else {
                    let whole = Run {
                        arguments: arguments.clone(),
                        network: Network::Machine,
                    };
                    assert_eq!(runs, vec![whole], "{crate_name} {target}");
                    continue;
                };
                let mut own = arguments.clone();
                for test in tests {
                    own.extend(words(&["--skip", test]));
                }
                let mut expected = vec![Run {
                    arguments: own,
                    network: Network::Own,
                }];
                let asked: Vec<String> = tests
                    .iter()
                    .filter(|test| filter.is_none_or(|filter| test.contains(filter)))
                    .cloned()
                    .collect();
                if !asked.is_empty() {
                    let mut machine: Vec<String> = arguments
                        .iter()
                        .filter(|word| word.starts_with('-'))
                        .cloned()
                        .collect();
                    machine.extend(asked);
                    machine.push("--exact".to_owned());
                    expected.push(Run {
                        arguments: machine,
                        network: Network::Machine,
                    });
                }
                assert_eq!(runs, expected, "{crate_name} {target} {arguments:?}");
            }
        }
    }
}

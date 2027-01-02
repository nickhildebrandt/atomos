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
//!
//! A test that starts a process (`ci/forking-tests.tsv`, [`super::forking`])
//! is left out of every one of those runs and run in a process of its own,
//! alone, in the network the list here gives it -- the step's, or the
//! machine's where this list binds it ([`MachineBound::runs`]).

use std::path::{Path, PathBuf};

use super::forking::{Forking, Listing, Sharing, Unlisted};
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
    /// Why a list of the runner's -- this one, or [`super::forking`]'s -- could
    /// not be read.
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
        /// A row out of the list's form: each says every column its header
        /// declares -- here its crate, its target, a test or `*`, and why: a
        /// test needs the machine for a reason, or not at all.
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

/// How one program is run: its arguments, in a network, its tests side by
/// side or one alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// What it is handed.
    pub arguments: Vec<String>,
    /// Where.
    pub network: Network,
    /// Whether its tests share its process.
    pub sharing: Sharing,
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

    /// How `recorded`, a program of a step run in `network`, is run: a run
    /// each ([`Run`]), as the module says. A step on the machine's network
    /// runs every program there, whatever this list says.
    ///
    /// Every test `forking` names of the program is left out of the runs of
    /// its tests side by side (`--skip`) and run alone where the step asks
    /// for it, after them, in the order that list names them; a program it
    /// names whole runs its tests one after another in each run, its process
    /// theirs alone. Which tests
    /// the step asks for is the program's own answer, `listed`, asked only
    /// of a program with such a test: libtest's `--skip` takes away every
    /// test whose name holds the one it is given, where the step's words
    /// ask for no exact match, so a test that only its name's holding a
    /// listed one's took away runs in a run of its own, beside others,
    /// named exactly; and a run that would be handed no test is none.
    ///
    /// # Errors
    ///
    /// Why `listed` could not answer.
    pub fn runs(
        &self,
        forking: &Forking,
        recorded: &Recorded,
        network: Network,
        listed: impl FnOnce() -> Result<Listing, Unlisted>,
    ) -> Result<Vec<Run>, Unlisted> {
        let crate_name = recorded
            .environment
            .get("CARGO_PKG_NAME")
            .map_or("-", String::as_str);
        let name = program_name(&recorded.program);
        let binding = self.binding(crate_name, &name, network);
        let mut runs = binding.runs(&recorded.arguments);
        let named = forking.of(crate_name, &name);
        if named.whole {
            // Its tests one after another, in its one process: none beside
            // another, and the process told it is theirs alone.
            for run in &mut runs {
                run.arguments = kept_but_threads(&run.arguments);
                run.arguments
                    .extend(["--test-threads", "1"].map(str::to_owned));
                run.sharing = Sharing::Alone;
            }
            return Ok(runs);
        }
        if named.tests.is_empty() {
            return Ok(runs);
        }
        let listing = listed()?;
        // Which target the program is, cargo said; a program it said none
        // of is held to no row.
        if let Some(target) = &recorded.target
            && !chooses(&recorded.arguments)
        {
            let lacked = forking.lacked(
                crate_name,
                &target.to_string(),
                &recorded.features,
                &listing.every,
            );
            if !lacked.is_empty() {
                return Err(Unlisted::Lacked { tests: lacked });
            }
        }
        Ok(binding.apart(runs, &named.tests, &listing.asked, &recorded.arguments))
    }

    /// What this list binds to the machine of the program `name` of
    /// `crate_name`, in a step run in `network`.
    fn binding(&self, crate_name: &str, name: &str, network: Network) -> Binding {
        let mut binding = Binding {
            whole: network == Network::Machine,
            tests: Vec::new(),
        };
        for ((listed, target), bound) in &self.0 {
            if listed == crate_name && target_is(target, name) {
                match bound {
                    Bound::Whole => binding.whole = true,
                    Bound::Tests(named) => binding.tests.extend(named.iter().cloned()),
                }
            }
        }
        binding
    }
}

/// What a program has of the machine's network: all of it, or the tests
/// named.
struct Binding {
    /// Whether the whole program runs there.
    whole: bool,
    /// The tests that run there alone, where it does not.
    tests: Vec<String>,
}

impl Binding {
    /// The network `test` runs in.
    fn network_of(&self, test: &String) -> Network {
        if self.whole || self.tests.contains(test) {
            Network::Machine
        } else {
            Network::Own
        }
    }

    /// The runs of a program handed `arguments`, its tests side by side:
    /// in a network of its own but those bound to the machine, or all on
    /// the machine's.
    fn runs(&self, arguments: &[String]) -> Vec<Run> {
        let shared = |arguments, network| Run {
            arguments,
            network,
            sharing: Sharing::Shared,
        };
        if self.whole {
            return vec![shared(arguments.to_vec(), Network::Machine)];
        }
        if self.tests.is_empty() {
            return vec![shared(arguments.to_vec(), Network::Own)];
        }
        let mut without = arguments.to_vec();
        for test in &self.tests {
            without.push("--skip".to_owned());
            without.push(test.clone());
        }
        let mut runs = vec![shared(without, Network::Own)];
        let chosen = asked(arguments, &self.tests);
        if !chosen.is_empty() {
            // The rest of the arguments -- `--ignored` and the like -- kept;
            // the tests named whole in place of the names and skips that
            // chose them.
            let mut machine = kept(arguments, false);
            machine.extend(chosen);
            machine.push("--exact".to_owned());
            runs.push(shared(machine, Network::Machine));
        }
        runs
    }

    /// `runs`, the program's runs side by side, without the tests of
    /// `alone`, and each of those of them `listed` -- the tests the step's
    /// `arguments` ask for, as the program lists them -- run alone after
    /// them; a test only a skip's part of its name took away run beside
    /// others, named exactly; a run asked for no test none.
    fn apart(
        &self,
        mut runs: Vec<Run>,
        alone: &[String],
        listed: &[String],
        arguments: &[String],
    ) -> Vec<Run> {
        for run in &mut runs {
            for test in alone {
                run.arguments.push("--skip".to_owned());
                run.arguments.push(test.clone());
            }
        }
        runs.retain(|run| !asked(&run.arguments, listed).is_empty());
        let lost: Vec<&String> = listed
            .iter()
            .filter(|test| {
                !alone.contains(test)
                    && runs
                        .iter()
                        .all(|run| asked(&run.arguments, std::slice::from_ref(test)).is_empty())
            })
            .collect();
        for network in [Network::Own, Network::Machine] {
            let mut words = kept(arguments, false);
            let before = words.len();
            words.extend(
                lost.iter()
                    .filter(|test| self.network_of(test) == network)
                    .map(|test| (*test).clone()),
            );
            if words.len() > before {
                words.push("--exact".to_owned());
                runs.push(Run {
                    arguments: words,
                    network,
                    sharing: Sharing::Shared,
                });
            }
        }
        for test in alone.iter().filter(|test| listed.contains(test)) {
            let mut words = kept(arguments, true);
            words.push(test.clone());
            words.extend(["--exact", "--test-threads", "1"].map(str::to_owned));
            runs.push(Run {
                arguments: words,
                network: self.network_of(test),
                sharing: Sharing::Alone,
            });
        }
        runs
    }
}

/// Whether `arguments`, a step's words to its program, choose some of its
/// tests: a name, a skip or `--ignored` -- where they do, a test its
/// listing lacks may be one they left out.
fn chooses(arguments: &[String]) -> bool {
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        if word == "--skip" || word.starts_with("--skip=") || word == "--ignored" {
            return true;
        }
        if VALUED_OPTIONS.contains(&word.as_str()) {
            words.next();
        } else if !word.starts_with('-') {
            return true;
        }
    }
    false
}

/// `arguments`, every word but how many threads run the tests.
fn kept_but_threads(arguments: &[String]) -> Vec<String> {
    let mut kept = Vec::new();
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        if word == "--test-threads" {
            words.next();
        } else if !word.starts_with("--test-threads=") {
            kept.push(word.clone());
        }
    }
    kept
}

/// libtest's options of `arguments`, with their values, but those that
/// choose its tests -- its filters, `--skip` and `--exact` -- and,
/// `threaded`, but how many threads run them: the words a run of tests the
/// runner names itself keeps of its step's.
fn kept(arguments: &[String], threaded: bool) -> Vec<String> {
    let mut kept = Vec::new();
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        if word == "--skip" || (threaded && word == "--test-threads") {
            words.next();
        } else if word.starts_with("--skip=") || (threaded && word.starts_with("--test-threads=")) {
        } else if VALUED_OPTIONS.contains(&word.as_str()) {
            kept.push(word.clone());
            kept.push(words.next().cloned().unwrap_or_default());
        } else if word != "--exact" && word.starts_with('-') {
            kept.push(word.clone());
        }
    }
    kept
}

/// Whether `target`, as a list names it (`<kind>/<name>`), is the program
/// `name` ([`program_name`]): its kind aside, `-` read as `_`.
#[must_use]
pub fn target_is(target: &str, name: &str) -> bool {
    let target_name = target.split_once('/').map_or(target, |(_, name)| name);
    target_name.replace('-', "_") == name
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

    use atomos_conformance::lists::identity::Target;

    use super::{Error, MachineBound, Network, Run, asked, program_name, stem};
    use crate::programs::forking::{Forking, Listing, Sharing, Unlisted};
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
            sharing: Sharing::Shared,
        }
    }

    /// The runs of `recorded` in a step of a network of its own as `list`
    /// says, of a program no test of which starts a process.
    fn runs(list: &MachineBound, recorded: &Recorded) -> Vec<Run> {
        list.runs(&Forking::default(), recorded, Network::Own, || {
            Err(Unlisted::Uncounted)
        })
        .expect("planned")
    }

    /// Verifies: REQ-CI-613. Technique: partition. Oracle: specification.
    /// The list's kinds of row and libtest's ways of asking -- by part, whole,
    /// skipped, by another name -- against libtest's documented matching.
    #[test]
    fn a_program_runs_in_its_own_network_but_what_the_list_binds_to_the_machine() {
        let whole = list("# a comment\n\nplanted\ttest/probe\t*\tneeds the machine\n");
        let one = list("planted\ttest/probe\tfirst\tneeds the machine\n");
        let none = MachineBound::default();
        assert_eq!(runs(&none, &probe(&[])), vec![run(&[], Network::Own)]);
        assert_eq!(
            runs(&whole, &probe(&["a"])),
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
            assert_eq!(runs(&one, &probe(arguments)), wanted, "{arguments:?}");
        }
        // A whole row after a test's binds the whole binary.
        let both = list(
            "planted\ttest/probe\tfirst\twhy\nplanted\ttest/probe\t*\twhy\nplanted\ttest/probe\tsecond\twhy\n",
        );
        assert_eq!(runs(&both, &probe(&[])), vec![run(&[], Network::Machine)]);
        // Two targets of one name, bound by a test each: skipped, and run
        // on the machine, in the order the list names them.
        let two = list("planted\ttest/probe\tsecond\twhy\nplanted\tlib/probe\tfirst\twhy\n");
        assert_eq!(
            runs(&two, &probe(&[])),
            vec![
                run(&["--skip", "second", "--skip", "first"], Network::Own),
                run(&["second", "first", "--exact"], Network::Machine),
            ]
        );
        // Another crate's binary of the name is not bound.
        let other = list("other\ttest/probe\t*\twhy\n");
        assert_eq!(runs(&other, &probe(&[])), vec![run(&[], Network::Own)]);
    }

    /// The forking list of `text`'s rows, under its header.
    fn forking(text: &str) -> Forking {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("forking-tests.tsv");
        std::fs::write(
            &path,
            format!("# kind: data\n# columns:\tcrate\ttarget\ttest\tfeatures\twhy\n{text}"),
        )
        .expect("the list written");
        Forking::read(&path).expect("the list read")
    }

    fn alone(arguments: &[&str], network: Network) -> Run {
        Run {
            arguments: words(arguments),
            network,
            sharing: Sharing::Alone,
        }
    }

    /// The program's answer: `every` test it has under the step's words,
    /// `asked` those the step runs.
    fn listing(every: &[&str], asked: &[&str]) -> impl FnOnce() -> Result<Listing, Unlisted> {
        let listing = Listing {
            every: words(every),
            asked: words(asked),
        };
        move || Ok(listing)
    }

    /// The program's answer: `tests`, every test it has and the step asks.
    fn listed(tests: &[&str]) -> impl FnOnce() -> Result<Listing, Unlisted> {
        listing(tests, tests)
    }

    /// The forking list of the probe's two tests that start a process.
    fn two() -> Forking {
        forking("planted\ttest/probe\tc::third\t-\tsh\nplanted\ttest/probe\ta::first\t-\tsh\n")
    }

    /// Verifies: REQ-CI-6131. Technique: partition. Oracle: specification.
    /// A program with tests that start a process: each listed test the step
    /// asks for left out of the runs side by side and run alone, after them,
    /// in the list's order; a test only a listed one's name took away run
    /// beside others, named exactly; a run asked for no test none; the
    /// step's own words kept but its filters and threads; and a listed test
    /// the program does not list, or the step does not ask, not run.
    #[test]
    fn a_listed_test_that_starts_a_process_runs_alone_and_no_other_beside_it() {
        let none = MachineBound::default();
        let two = two();
        assert_eq!(
            none.runs(
                &two,
                &probe(&[]),
                Network::Own,
                listed(&["a::first", "a::first_two", "b::second", "c::third"])
            ),
            Ok(vec![
                run(&["--skip", "c::third", "--skip", "a::first"], Network::Own),
                run(&["a::first_two", "--exact"], Network::Own),
                alone(
                    &["c::third", "--exact", "--test-threads", "1"],
                    Network::Own
                ),
                alone(
                    &["a::first", "--exact", "--test-threads", "1"],
                    Network::Own
                ),
            ])
        );
        // The step's words: its filter and its threads given up, `--ignored`
        // kept; the program's answer under them says which are asked.
        assert_eq!(
            none.runs(
                &two,
                &probe(&[
                    "--test-threads",
                    "4",
                    "--ignored",
                    "fir",
                    "--test-threads=2"
                ]),
                Network::Own,
                listed(&["a::first"])
            ),
            Ok(vec![alone(
                &["--ignored", "a::first", "--exact", "--test-threads", "1"],
                Network::Own
            )])
        );
        // Under an exact match the skips are exact: nothing is taken away
        // beside the listed tests.
        assert_eq!(
            none.runs(
                &two,
                &probe(&["--exact", "a::first_two", "c::third"]),
                Network::Own,
                listed(&["a::first_two", "c::third"])
            ),
            Ok(vec![
                run(
                    &[
                        "--exact",
                        "a::first_two",
                        "c::third",
                        "--skip",
                        "c::third",
                        "--skip",
                        "a::first"
                    ],
                    Network::Own
                ),
                alone(
                    &["c::third", "--exact", "--test-threads", "1"],
                    Network::Own
                ),
            ])
        );
        // Every test of the program starts a process: no run beside others.
        assert_eq!(
            none.runs(
                &two,
                &probe(&[]),
                Network::Own,
                listing(&["c::third", "a::first"], &["c::third"])
            ),
            Ok(vec![alone(
                &["c::third", "--exact", "--test-threads", "1"],
                Network::Own
            )])
        );
    }

    /// Verifies: REQ-CI-6131. Technique: partition. Oracle: specification.
    /// A listed test runs alone in the machine's network where the
    /// machine-bound list binds the test or its program, or the step is the
    /// machine's, and in the step's otherwise.
    #[test]
    fn a_test_run_alone_keeps_the_network_its_binding_gives_it() {
        let none = MachineBound::default();
        let two = two();
        // On the machine's network: the program bound whole, the test bound,
        // and the step the machine's.
        let whole = list("planted\ttest/probe\t*\twhy\n");
        let first = list("planted\ttest/probe\ta::first\twhy\n");
        assert_eq!(
            whole.runs(
                &two,
                &probe(&[]),
                Network::Own,
                listing(
                    &["a::first", "b::second", "c::third"],
                    &["a::first", "b::second"]
                )
            ),
            Ok(vec![
                run(
                    &["--skip", "c::third", "--skip", "a::first"],
                    Network::Machine
                ),
                alone(
                    &["a::first", "--exact", "--test-threads", "1"],
                    Network::Machine
                ),
            ])
        );
        assert_eq!(
            none.runs(
                &two,
                &probe(&[]),
                Network::Machine,
                listing(
                    &["a::first", "b::second", "c::third"],
                    &["a::first", "b::second"]
                )
            ),
            Ok(vec![
                run(
                    &["--skip", "c::third", "--skip", "a::first"],
                    Network::Machine
                ),
                alone(
                    &["a::first", "--exact", "--test-threads", "1"],
                    Network::Machine
                ),
            ])
        );
        assert_eq!(
            first.runs(
                &two,
                &probe(&[]),
                Network::Own,
                listing(
                    &["a::first", "b::second", "c::third"],
                    &["a::first", "b::second"]
                )
            ),
            Ok(vec![
                run(
                    &[
                        "--skip", "a::first", "--skip", "c::third", "--skip", "a::first"
                    ],
                    Network::Own
                ),
                alone(
                    &["a::first", "--exact", "--test-threads", "1"],
                    Network::Machine
                ),
            ])
        );
    }

    /// Verifies: REQ-CI-6131. Technique: partition. Oracle: specification.
    /// A program listed whole runs its tests one after another in each of
    /// its runs, the process theirs alone, and is not asked for its tests;
    /// another program's tests are not its own; and a program that cannot
    /// list its tests is refused, saying why.
    #[test]
    fn a_program_listed_whole_runs_its_tests_one_after_another() {
        let none = MachineBound::default();
        let first = list("planted\ttest/probe\ta::first\twhy\n");
        let whole_forking = forking("planted\ttest/probe\t*\t-\tone compositor\n");
        assert_eq!(
            first.runs(
                &whole_forking,
                &probe(&["--test-threads", "4", "a::", "--test-threads=2"]),
                Network::Own,
                || Err(Unlisted::Uncounted)
            ),
            Ok(vec![
                alone(
                    &["a::", "--skip", "a::first", "--test-threads", "1"],
                    Network::Own
                ),
                alone(
                    &["a::first", "--exact", "--test-threads", "1"],
                    Network::Machine
                ),
            ])
        );
        // Another program's tests, and a program that cannot list its own.
        assert_eq!(
            none.runs(
                &forking("other\ttest/probe\ta::first\t-\tsh\n"),
                &probe(&[]),
                Network::Own,
                || Err(Unlisted::Uncounted)
            ),
            Ok(vec![run(&[], Network::Own)])
        );
        assert_eq!(
            none.runs(&two(), &probe(&[]), Network::Own, || Err(
                Unlisted::Failed {
                    status: "101".to_owned(),
                    said: "no such option".to_owned()
                }
            )),
            Err(Unlisted::Failed {
                status: "101".to_owned(),
                said: "no such option".to_owned()
            })
        );
    }

    /// Verifies: REQ-CI-6203. Technique: partition of a step's words --
    /// none, a name, a skip, `--ignored`, only options -- and of the
    /// features a program was built with. Oracle: specification. A program
    /// whose listing lacks a test the list names of it is refused, naming
    /// the test, where the step's words choose none of its tests and it
    /// was built with the features the row names; a test of a feature it
    /// was built without, a row of another target of its name -- a library
    /// and its binary of one name -- and a program cargo named no target of
    /// are none it lacks.
    #[test]
    fn a_program_that_lacks_a_listed_test_is_refused_unless_its_words_choose() {
        let none = MachineBound::default();
        let gone = forking(
            "planted\ttest/probe\ta::first\t-\tsh\nplanted\ttest/probe\tc::gone\t-\tsh\n\
             planted\ttest/probe\tn::online\tnetwork\tsh\n",
        );
        let lacked = |tests: &[&str]| {
            Err(Unlisted::Lacked {
                tests: words(tests),
            })
        };
        let targeted = |arguments: &[&str]| Recorded {
            target: Target::of("test/probe"),
            ..probe(arguments)
        };
        for arguments in [&[][..], &["--test-threads", "4", "--include-ignored"][..]] {
            assert_eq!(
                none.runs(
                    &gone,
                    &targeted(arguments),
                    Network::Own,
                    listed(&["a::first"])
                ),
                lacked(&["c::gone"]),
                "{arguments:?}"
            );
        }
        let mut built = targeted(&[]);
        built.features = words(&["network"]);
        assert_eq!(
            none.runs(&gone, &built, Network::Own, listed(&["a::first"])),
            lacked(&["c::gone", "n::online"])
        );
        // The rows of another target of the name, and a program cargo said
        // no target of, are not its own.
        let library = Recorded {
            target: Target::of("lib/probe"),
            ..probe(&[])
        };
        for program in [library, probe(&[])] {
            assert_eq!(
                none.runs(&gone, &program, Network::Own, listed(&["a::first"]))
                    .map(|runs| runs.len()),
                Ok(1),
                "{program:?}"
            );
        }
        for arguments in [
            &["a::"][..],
            &["--skip", "b"],
            &["--skip=b"],
            &["--ignored"],
        ] {
            assert_eq!(
                none.runs(
                    &gone,
                    &targeted(arguments),
                    Network::Own,
                    listed(&["a::first"])
                )
                .map(|runs| runs.len()),
                Ok(1),
                "{arguments:?}"
            );
        }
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
                let planned = runs(&listed, &recorded);
                let Some(tests) = tests else {
                    let whole = Run {
                        arguments: arguments.clone(),
                        network: Network::Machine,
                        sharing: Sharing::Shared,
                    };
                    assert_eq!(planned, vec![whole], "{crate_name} {target}");
                    continue;
                };
                let mut own = arguments.clone();
                for test in tests {
                    own.extend(words(&["--skip", test]));
                }
                let mut expected = vec![Run {
                    arguments: own,
                    network: Network::Own,
                    sharing: Sharing::Shared,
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
                        sharing: Sharing::Shared,
                    });
                }
                assert_eq!(planned, expected, "{crate_name} {target} {arguments:?}");
            }
        }
    }
}

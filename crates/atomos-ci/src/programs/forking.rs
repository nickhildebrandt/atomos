// SPDX-License-Identifier: Apache-2.0

//! The tests that start a process, each run in a process of its own
//! (CONTRIBUTING §5d rule 59; decision 0144, amended 2026-12-28).
//!
//! A program's tests run side by side, threads of one process, and every
//! process one of them starts is a fork of that process: until it executes
//! its program, the child holds a copy of every descriptor the process
//! has open -- those of the other tests running beside it. A file another
//! test is still writing cannot then be executed (`ETXTBSY`), and a
//! listener another test closed still takes connections, or holds its
//! port. Each instance was mended in its test, eight times in nine days
//! (2026-12-13 to 12-21); a descriptor opened by any code of a test beside
//! it is one more. A test that runs alone in its program has none beside
//! it, and the class has no instance there.
//!
//! So `ci/forking-tests.tsv` lists every test that starts a process, by
//! its crate, its target and its full name, with why: the programs it
//! starts. The runner takes each listed test out of its program's runs side
//! by side (`--skip`, libtest's own) and runs it alone where the step's
//! arguments ask for it: `<test> --exact --test-threads 1`, a process of
//! its own, in the network [`super::bound`] gives it. A program listed
//! whole (`*`) -- a `harness = false` target, whose tests need its one
//! process: GTK on its main thread and one compositor (decision 0104), a
//! namespace its `main` entered, what its `main` started before them --
//! runs its tests one after another (`--test-threads 1`), none beside
//! another, its process told it is theirs alone. Every program the
//! runner starts is told which of the two it is ([`VARIABLE`],
//! [`Sharing`]), and the testkit's one way to start a program refuses to
//! start one in a process whose tests run side by side
//! (`atomos_testkit::run::command`): a test that starts a process and is
//! not listed fails in the first gate that runs it, saying where it is to
//! be listed.
//!
//! A crate's library and a binary of one name are one program here, as
//! they are to the machine-bound list ([`super::bound::program_name`]).

use std::path::Path;
use std::time::Duration;

use super::bound::Error;
use super::recorded::Recorded;
use crate::process::Program;

/// The list, by its path from the repository's root.
pub const LIST: &str = "ci/forking-tests.tsv";

/// The variable every program the runner starts is told by whether its
/// tests run side by side or one alone: [`Sharing::word`]. The testkit
/// reads it by the same name (`atomos_testkit::sharing::TEST_PROCESS`).
pub const VARIABLE: &str = "ATOMOS_TEST_PROCESS";

/// Whether a program's process is its tests' together or one test's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sharing {
    /// Its tests run side by side, threads of one process: none of them
    /// may start a process.
    Shared,
    /// One listed test runs in it alone.
    Alone,
}

impl Sharing {
    /// The word [`VARIABLE`] says it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Shared => "shared",
            Self::Alone => "alone",
        }
    }
}

atomos_error::error! {
    /// Why a program with a listed test could not list the tests its step
    /// asks for, which the runner then does not start.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unlisted {
        /// It could not be started, or did not end within its bound.
        #[error("its listing could not be run: {why}")]
        Unrun {
            /// Why, as the process said it.
            why: String,
        },
        /// It ended failed.
        #[error("its listing ended with status {status}: {said}")]
        Failed {
            /// Its status.
            status: String,
            /// What it said on its standard error.
            said: String,
        },
        /// It named other than its count.
        #[error("its listing counted {counted} tests and named {named}")]
        Miscounted {
            /// libtest's count.
            counted: usize,
            /// The tests it named.
            named: usize,
        },
        /// It ended without libtest's count.
        #[error("its listing ended without libtest's count of its tests")]
        Uncounted,
        /// It lacks tests the list names of it, its step's words choosing none
        /// of its tests: each a test renamed or gone, whose row stays behind.
        #[error("the list names tests it does not have: {}", tests.join(", "))]
        Lacked {
            /// The tests, in the list's order.
            tests: Vec<String>,
        },
    }
}

impl Unlisted {
    /// What the program's log says of it, not started for it.
    #[must_use]
    pub fn refusal(&self) -> String {
        match self {
            Self::Lacked { .. } => format!(
                "its tests that start a process ({LIST}) run each alone, and {self}: a test \
                 renamed or taken away has its row renamed or taken away in the same change"
            ),
            _ => format!(
                "its tests that start a process ({LIST}) run each alone, and the program could \
                 not list the tests its step asks for: {self}"
            ),
        }
    }
}

/// The columns of a row of the list, as its header declares them: the
/// features of its crate the test is compiled with, comma-separated, `-`
/// for none.
const FORKING_FORM: atomos_tsv::Form<5> =
    atomos_tsv::Form::new(["crate", "target", "test", "features", "why"]);

/// What a program lists of its tests, handed its step's words.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listing {
    /// Every test it has under them, ignored or not (`--list`).
    pub every: Vec<String>,
    /// Those its step runs: without the ignored, where the step runs none
    /// of them.
    pub asked: Vec<String>,
}

/// One row of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    /// Its crate.
    owner: String,
    /// Its target, as cargo names it.
    target: String,
    /// The test's full name, or `*`.
    test: String,
    /// The features of its crate the test is compiled with.
    features: Vec<String>,
}

/// What the list says of one program.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listed {
    /// Whether it is listed whole: its tests one after another, in its one
    /// process.
    pub whole: bool,
    /// The tests listed of it, each run alone, in the list's order.
    pub tests: Vec<String>,
}

/// The list read: each test, by its crate, its target as cargo names it
/// (`<kind>/<name>`) and its full name, with the features it is compiled
/// with, in the order the list names them -- the order its program's skips
/// are handed in, and so its key.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Forking(Vec<Row>);

impl Forking {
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
        let mut named = Vec::new();
        for row in FORKING_FORM.rows(&text) {
            let [crate_name, target, full_name, features, _why] = row
                .map_err(|source| Error::Row {
                    path: path.to_owned(),
                    source,
                })?
                .values;
            named.push(Row {
                owner: crate_name.to_owned(),
                target: target.to_owned(),
                test: full_name.to_owned(),
                features: features
                    .split(',')
                    .filter(|feature| *feature != "-")
                    .map(str::to_owned)
                    .collect(),
            });
        }
        FORKING_FORM
            .declared(&text)
            .map_err(|source| Error::Undeclared {
                path: path.to_owned(),
                source,
            })?;
        Ok(Self(named))
    }

    /// What the list names of the program `name` of `crate_name`, as
    /// [`super::bound::program_name`] names a program: whole, where a row
    /// of it says `*`, and its tests, in the list's order.
    #[must_use]
    pub fn of(&self, crate_name: &str, name: &str) -> Listed {
        let mut listed = Listed::default();
        for row in self.rows_of(crate_name, name) {
            if row.test == "*" {
                listed.whole = true;
            } else if !listed.tests.contains(&row.test) {
                // A library and a binary of one name are one program: a
                // test of each one test of it, run alone once.
                listed.tests.push(row.test.clone());
            }
        }
        listed
    }

    /// The tests the list names of the target `target` of `crate_name`
    /// (`<kind>/<name>`, as cargo said it built the program) that `every`,
    /// the program's listing, lacks, though cargo built it with every
    /// feature the row names (`built_with`): each a test renamed or gone,
    /// whose row stays behind. A test of a feature the program was built
    /// without is none it could have, and a test of the crate's library is
    /// none its binary of the same name has.
    #[must_use]
    pub fn lacked(
        &self,
        crate_name: &str,
        target: &str,
        built_with: &[String],
        every: &[String],
    ) -> Vec<String> {
        let mut lacked: Vec<String> = Vec::new();
        for row in self
            .0
            .iter()
            .filter(|row| row.owner == crate_name && row.target == target)
        {
            if row.test != "*"
                && row
                    .features
                    .iter()
                    .all(|feature| built_with.contains(feature))
                && !every.contains(&row.test)
                && !lacked.contains(&row.test)
            {
                lacked.push(row.test.clone());
            }
        }
        lacked
    }

    /// The rows of the program `name` of `crate_name`, in the list's order.
    fn rows_of<'a>(&'a self, crate_name: &'a str, name: &'a str) -> impl Iterator<Item = &'a Row> {
        self.0.iter().filter(move |row| {
            row.owner == crate_name && super::bound::target_is(&row.target, name)
        })
    }

    /// How the runner ran the test `test` of the program `name` of
    /// `crate_name`: alone where this list names it or its program whole,
    /// beside the program's other tests otherwise -- what the verdict's
    /// repetitions of a failed test tell its program.
    #[must_use]
    pub fn sharing(&self, crate_name: &str, name: &str, test: &str) -> Sharing {
        let listed = self.of(crate_name, name);
        if listed.whole || listed.tests.iter().any(|named| named == test) {
            Sharing::Alone
        } else {
            Sharing::Shared
        }
    }
}

/// How long a program may take to list its tests.
const LISTED_WITHIN: Duration = Duration::from_mins(2);

/// The tests `recorded` has and runs as its step hands it its words, as it
/// lists them itself (`--list`, libtest's, which chooses as a run does):
/// or why it could not say. libtest's listing holds the ignored tests too,
/// which a run asked for neither `--ignored` nor `--include-ignored` does
/// not run: those its listing under `--ignored` names are taken away from
/// those it runs. Its coverage counters, where it is measured, go to a
/// file of `results`, which no report reads: a listing is no test.
pub(super) fn listed(recorded: &Recorded, results: &Path) -> Result<Listing, Unlisted> {
    let every = listing(recorded, results, &[])?;
    if recorded
        .arguments
        .iter()
        .any(|word| word == "--ignored" || word == "--include-ignored")
    {
        return Ok(Listing {
            asked: every.clone(),
            every,
        });
    }
    let ignored = listing(recorded, results, &["--ignored"])?;
    Ok(Listing {
        asked: every
            .iter()
            .filter(|test| !ignored.contains(test))
            .cloned()
            .collect(),
        every,
    })
}

/// The tests `recorded` lists, handed its step's words and `more`: each
/// line `<name>: test`, as many as libtest's count after them says. Its
/// words of its output alone -- `--quiet`, `-q`, `--format` -- are not
/// handed, so that it says that count.
fn listing(recorded: &Recorded, results: &Path, more: &[&str]) -> Result<Vec<String>, Unlisted> {
    let mut environment = recorded.environment.clone();
    if environment.contains_key("LLVM_PROFILE_FILE") {
        environment.insert(
            "LLVM_PROFILE_FILE".to_owned(),
            results.join("listed-%p.profraw").display().to_string(),
        );
    }
    let mut words = Vec::new();
    let mut handed = recorded.arguments.iter();
    while let Some(word) = handed.next() {
        match word.as_str() {
            "--quiet" | "-q" => {}
            "--format" => {
                handed.next();
            }
            _ if word.starts_with("--format=") => {}
            _ => words.push(word.as_str()),
        }
    }
    let said = Program::new(&recorded.program)
        .args(words)
        .args(more)
        .arg("--list")
        .current_dir(&recorded.directory)
        .environment(&environment)
        .output(LISTED_WITHIN)
        .map_err(|error| Unlisted::Unrun {
            why: atomos_error::said(&error),
        })?;
    if !said.exit.success() {
        return Err(Unlisted::Failed {
            status: said.exit.status().to_string(),
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        });
    }
    let output = String::from_utf8_lossy(&said.output);
    let tests: Vec<String> = output
        .lines()
        .filter_map(|line| line.strip_suffix(": test"))
        .map(str::to_owned)
        .collect();
    // libtest's last line: `<n> tests, <m> benchmarks`, `1 test` for one.
    let counted = output.lines().rev().find_map(|line| {
        let (count, _) = line.split_once(", ")?;
        count
            .strip_suffix(" tests")
            .or_else(|| count.strip_suffix(" test"))?
            .parse::<usize>()
            .ok()
    });
    match counted {
        Some(count) if count == tests.len() => Ok(tests),
        Some(counted) => Err(Unlisted::Miscounted {
            counted,
            named: tests.len(),
        }),
        None => Err(Unlisted::Uncounted),
    }
}

#[cfg(test)]
mod tests {
    use super::{Forking, Listed, Listing, Sharing, Unlisted, VARIABLE};
    use crate::programs::bound::Error;
    use crate::programs::recorded::Recorded;

    /// The list's header, which declares its columns.
    const HEADER: &str = "# kind: data\n# columns:\tcrate\ttarget\ttest\tfeatures\twhy\n";

    /// Verifies: REQ-CI-6131. Technique: partition. Oracle: specification.
    /// A list's tests by their program -- its crate and its target's name,
    /// a library and a binary of one name one program -- in the list's
    /// order, and a program listed whole; a row without its why, a header
    /// of other columns and a list that is not there refused.
    #[test]
    fn the_list_names_each_test_by_its_crate_and_program_in_its_order() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("forking-tests.tsv");
        std::fs::write(
            &path,
            format!(
                "{HEADER}# a comment\n\nplanted\ttest/probe\tsecond\t-\tsh\n\
                 planted\tlib/probe\tfirst\t-\tsh, setpriv\nother\ttest/probe\tthird\t-\tsh\n\
                 planted\ttest/probe-two\tfourth\t-\tsh\nplanted\ttest/window\t*\t-\tone compositor\n"
            ),
        )
        .expect("the list written");
        let list = Forking::read(&path).expect("the list read");
        let tests = |tests: &[&str]| Listed {
            whole: false,
            tests: tests.iter().map(|test| (*test).to_owned()).collect(),
        };
        assert_eq!(list.of("planted", "probe"), tests(&["second", "first"]));
        assert_eq!(list.of("other", "probe"), tests(&["third"]));
        assert_eq!(list.of("planted", "probe_two"), tests(&["fourth"]));
        assert_eq!(list.of("planted", "other"), Listed::default());
        assert_eq!(
            list.of("planted", "window"),
            Listed {
                whole: true,
                tests: Vec::new()
            }
        );
        assert_eq!(Forking::default().of("planted", "probe"), Listed::default());
        std::fs::write(&path, format!("{HEADER}planted\ttest/probe\tfirst\t-\n"))
            .expect("the list written");
        let refused = Forking::read(&path).expect_err("a row without the programs it starts");
        assert!(
            atomos_error::said(&refused)
                .ends_with("line 3 has no column `why`: write it, a tab before it"),
            "{refused:?}"
        );
        std::fs::write(
            &path,
            "# kind: data\n# columns:\tcrate\ttarget\ttest\tfeatures\tstarts\nplanted\ttest/probe\tfirst\t-\tsh\n",
        )
        .expect("the list written");
        assert!(matches!(
            Forking::read(&path),
            Err(Error::Undeclared { .. })
        ));
        assert!(matches!(
            Forking::read(&directory.path().join("none")),
            Err(Error::Unread { .. })
        ));
    }

    /// Verifies: REQ-CI-6131, REQ-CI-6132. Technique: partition. Oracle:
    /// specification. A test listed of a library and of its binary of one
    /// name is one test of the program, listed once; and a test is said
    /// to have run alone where it or its program is listed, and beside the
    /// program's others where not -- as the verdict tells its repetitions.
    #[test]
    fn a_test_listed_twice_of_one_program_is_one_and_its_sharing_is_the_list_s() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("forking-tests.tsv");
        std::fs::write(
            &path,
            format!(
                "{HEADER}planted\tlib/probe\tfirst\t-\tsh\nplanted\tbin/probe\tfirst\t-\tsh\n\
                 planted\ttest/window\t*\t-\tone compositor\n"
            ),
        )
        .expect("the list written");
        let list = Forking::read(&path).expect("the list read");
        assert_eq!(
            list.of("planted", "probe"),
            Listed {
                whole: false,
                tests: vec!["first".to_owned()]
            }
        );
        for (crate_name, name, test, sharing) in [
            ("planted", "probe", "first", Sharing::Alone),
            ("planted", "probe", "first_two", Sharing::Shared),
            ("planted", "window", "any", Sharing::Alone),
            ("other", "probe", "first", Sharing::Shared),
        ] {
            assert_eq!(
                list.sharing(crate_name, name, test),
                sharing,
                "{crate_name} {name} {test}"
            );
        }
    }

    /// Verifies: REQ-CI-6132. Technique: syntax. Oracle: specification.
    /// The words a program is told its sharing by, under the variable the
    /// testkit reads.
    #[test]
    fn a_program_is_told_whether_its_tests_share_its_process_by_the_testkit_s_variable() {
        assert_eq!(VARIABLE, atomos_testkit::sharing::TEST_PROCESS);
        assert_eq!(Sharing::Shared.word(), atomos_testkit::sharing::SHARED);
        assert_eq!(Sharing::Alone.word(), atomos_testkit::sharing::ALONE);
        assert_eq!(Sharing::Alone.word(), "alone");
    }

    /// Verifies: REQ-CI-6131. Technique: scenario. Oracle: invariant.
    /// The repository's own list reads, and names each test once.
    #[test]
    fn the_repository_s_list_reads_and_names_each_test_once() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ci/forking-tests.tsv");
        assert!(path.ends_with(super::LIST), "{}", path.display());
        let list = Forking::read(&path).expect("the repository's list read");
        let mut seen = std::collections::BTreeSet::new();
        for row in &list.0 {
            assert!(
                seen.insert((&row.owner, &row.target, &row.test)),
                "{} {} {} is listed twice",
                row.owner,
                row.target,
                row.test
            );
        }
    }

    /// Verifies: REQ-CI-6203. Technique: equivalence partitioning of a
    /// listed test against its program's listing -- there, gone, of a
    /// feature the program was built without, of one it was built with,
    /// a library's test asked of its binary of one name, the program whole.
    /// Oracle: specification -- a row a program it could hold lacks is
    /// stale; a feature's test is looked for only where it is compiled.
    #[test]
    fn a_listed_test_its_program_lacks_is_named_unless_a_feature_it_lacks_compiles_it() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("forking-tests.tsv");
        std::fs::write(
            &path,
            format!(
                "{HEADER}planted\tlib/probe\tthere\t-\tsh\nplanted\tlib/probe\tgone\t-\tsh\n\
                 planted\tbin/probe\tgone\t-\tsh\nplanted\tlib/probe\tonline\tnetwork\tsh\n\
                 planted\tlib/probe\tboth\tnetwork,harness\tsh\n\
                 planted\ttest/window\t*\t-\tone compositor\n"
            ),
        )
        .expect("the list written");
        let list = Forking::read(&path).expect("the list read");
        let owned = |words: &[&str]| -> Vec<String> {
            words.iter().map(|word| (*word).to_owned()).collect()
        };
        let every = owned(&["there", "other"]);
        assert_eq!(
            list.lacked("planted", "lib/probe", &[], &every),
            owned(&["gone"])
        );
        assert_eq!(
            list.lacked("planted", "lib/probe", &owned(&["network"]), &every),
            owned(&["gone", "online"])
        );
        assert_eq!(
            list.lacked(
                "planted",
                "lib/probe",
                &owned(&["harness", "network"]),
                &every
            ),
            owned(&["gone", "online", "both"])
        );
        assert_eq!(
            list.lacked(
                "planted",
                "lib/probe",
                &owned(&["network"]),
                &owned(&["there", "gone", "online"])
            ),
            Vec::<String>::new()
        );
        // The binary of the library's name is held to its own rows alone.
        assert_eq!(
            list.lacked("planted", "bin/probe", &[], &owned(&["gone"])),
            Vec::<String>::new()
        );
        assert_eq!(
            list.lacked("planted", "bin/probe", &[], &[]),
            owned(&["gone"])
        );
        assert_eq!(
            list.lacked("planted", "test/window", &[], &[]),
            Vec::<String>::new()
        );
        assert_eq!(
            list.lacked("other", "lib/probe", &[], &[]),
            Vec::<String>::new()
        );
    }

    /// Verifies: REQ-CI-6131. Technique: fault-injection. Oracle:
    /// specification. A program's own list of the tests its step's words
    /// ask for, read from its `--list` without its words of output, its
    /// ignored taken away unless the step runs them; its coverage counters
    /// kept out of the report's files, where it is measured.
    #[test]
    fn a_program_lists_the_tests_its_step_asks_for_itself() {
        let results = tempfile::tempdir().expect("a directory of the test's own");
        let listing = |script: &str, words: &[String], environment: &[(&str, &str)]| {
            let mut arguments = vec!["-c".to_owned(), script.to_owned()];
            arguments.extend(words.iter().cloned());
            let recorded = Recorded::new(
                "/bin/sh".to_owned(),
                arguments,
                "/".to_owned(),
                environment
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect(),
            );
            super::listed(&recorded, results.path())
        };
        let owned = |words: &[&str]| -> Vec<String> {
            words.iter().map(|word| (*word).to_owned()).collect()
        };
        // Its words and libtest's: `--ignored` names the ignored alone.
        let script = "if [ \"$1\" = --ignored ]; then printf 'b::first: test\\n\\n1 test, 0 benchmarks\\n'; \
                      else printf '%s: test\\nb::first: test\\nc: test\\nlong: benchmark\\n\\n3 tests, 1 benchmark\\n' \
                      \"${LLVM_PROFILE_FILE-unmeasured}\"; fi; test \"$0\" = run";
        let run = |words: &[&str]| -> Vec<String> {
            ["run"]
                .iter()
                .chain(words)
                .map(|word| (*word).to_owned())
                .collect()
        };
        assert_eq!(
            listing(script, &run(&["-q"]), &[("PATH", "/usr/bin:/bin")]),
            Ok(Listing {
                every: owned(&["unmeasured", "b::first", "c"]),
                asked: owned(&["unmeasured", "c"]),
            })
        );
        assert_eq!(
            listing(
                script,
                &run(&["--format", "terse"]),
                &[
                    ("PATH", "/usr/bin:/bin"),
                    ("LLVM_PROFILE_FILE", "/run/kept.profraw")
                ]
            ),
            Ok(Listing {
                every: vec![
                    results
                        .path()
                        .join("listed-%p.profraw")
                        .display()
                        .to_string(),
                    "b::first".to_owned(),
                    "c".to_owned()
                ],
                asked: vec![
                    results
                        .path()
                        .join("listed-%p.profraw")
                        .display()
                        .to_string(),
                    "c".to_owned()
                ],
            })
        );
        // A step that runs the ignored: what it lists, whole.
        assert_eq!(
            listing(script, &run(&["--ignored"]), &[("PATH", "/usr/bin:/bin")]),
            Ok(Listing {
                every: owned(&["b::first"]),
                asked: owned(&["b::first"]),
            })
        );
    }

    /// Verifies: REQ-CI-6131. Technique: fault-injection. Oracle:
    /// specification. A listing that ends failed, names other than its
    /// count, or has no count, and a program that cannot be started, each
    /// said why.
    #[test]
    fn a_listing_that_fails_or_miscounts_is_said_why() {
        let results = tempfile::tempdir().expect("a directory of the test's own");
        let listing = |script: &str, words: &[String], environment: &[(&str, &str)]| {
            let mut arguments = vec!["-c".to_owned(), script.to_owned()];
            arguments.extend(words.iter().cloned());
            let recorded = Recorded::new(
                "/bin/sh".to_owned(),
                arguments,
                "/".to_owned(),
                environment
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect(),
            );
            super::listed(&recorded, results.path())
        };
        let run = |words: &[&str]| -> Vec<String> {
            ["run"]
                .iter()
                .chain(words)
                .map(|word| (*word).to_owned())
                .collect()
        };
        assert_eq!(
            listing(
                "printf 'a: test\\nb: test\\n\\n1 test, 0 benchmarks\\n'",
                &run(&["--include-ignored"]),
                &[("PATH", "/usr/bin:/bin")]
            ),
            Err(Unlisted::Miscounted {
                counted: 1,
                named: 2
            })
        );
        assert_eq!(
            listing(
                "printf '{\"type\": \"test\"}\\n'",
                &run(&["--include-ignored"]),
                &[("PATH", "/usr/bin:/bin")]
            ),
            Err(Unlisted::Uncounted)
        );
        assert_eq!(
            listing("echo 'no such option' >&2; exit 3", &run(&[]), &[]),
            Err(Unlisted::Failed {
                status: "3".to_owned(),
                said: "no such option".to_owned()
            })
        );
        // A program that cannot be started.
        let gone = super::listed(
            &Recorded::new(
                "/no-such-program".to_owned(),
                Vec::new(),
                "/".to_owned(),
                std::collections::BTreeMap::new(),
            ),
            results.path(),
        )
        .expect_err("not started");
        assert!(
            matches!(&gone, Unlisted::Unrun { why } if why.contains("/no-such-program")),
            "{gone:?}"
        );
    }
}

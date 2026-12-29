// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask rerun <run> <test> [--program <kind>/<name>] [--times <n>]
//! [--archive <archive>]`: a
//! test of a run's record run again as its stage ran it -- its program
//! whole, as cargo started it in that run, its arguments, its directory,
//! its whole environment and so its thread count, zone and seed
//! ([`super::whole`]), its sibling tests beside it, under the mask
//! every program of a run starts with -- `<n>` times, the named test's own
//! result line read each time, each outcome said, and how many passed in a
//! row at the end. Run 300 times, it is the measurement that mends a test
//! in quarantine (decision 0259 §9: 300 passes in a row under the condition
//! it failed under); the stage's load is no part of what it reproduces,
//! and the summary says so.
//!
//! The run is named by its directory, `target/ci/<run>`, or by a path to
//! it; the test by its name as libtest says it, as the run's jobs' logs
//! name it -- a coverage stage's by the run it keeps whole -- and where
//! they name it in more than one program, by `--program`, the program's
//! target as the runner recorded it from cargo, `<kind>/<name>`
//! (`test/window`, `lib/atomos_files`; its file where the run kept no
//! target of it). Its program's start is the one the run kept
//! (`programs/`).
//!
//! A run of a part of the tier's whole run took its programs from the
//! archive its first part wrote (decision 0424 point 2,
//! [`crate::programs::archive`]); `--archive <archive>` lays the program
//! out from it first, with every file its batch reads, at the very paths
//! the run started it from -- so that a red repeats on any machine that
//! holds the tree at the same place and builds with the same toolchain,
//! not only where it ran. An archive of another tree, toolchain or
//! workspace is refused, and nothing laid out.
//!
//! The word `replay` is the fuzz corpora's stage's (`cargo xtask ci
//! replay`, [`crate::replay`]): one word, one sense.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use atomos_conformance::quarantine::MENDED_AFTER;
use atomos_output::Output;

use super::{REPETITION_WITHIN, starts, whole};
use crate::programs::recorded::Recorded;

/// The runs' directory beneath the target directory, `target/ci`: the
/// repository's, where a run places it ([`crate::task::run_directory`]),
/// from wherever in the repository rerun is asked; the working
/// directory's outside one.
fn runs() -> PathBuf {
    let here = std::env::current_dir().unwrap_or_default();
    let root = crate::repository::root(&here).unwrap_or(here);
    std::env::var_os("CARGO_TARGET_DIR")
        .filter(|directory| !directory.is_empty())
        .map_or_else(|| root.join("target"), PathBuf::from)
        .join("ci")
}

/// What `rerun` was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The run, by its directory's name or a path.
    pub run: String,
    /// The test's name.
    pub test: String,
    /// The test's program, where named.
    pub program: Option<String>,
    /// How many times it is run.
    pub times: u32,
    /// The archive its program is laid out from first, where named.
    pub archive: Option<PathBuf>,
}

/// A command line of `rerun` that does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// No run, or no test, named.
    #[error(
        "name the run and the test: cargo xtask rerun <run> <test> [--program <kind>/<name>] \
         [--times <n>] [--archive <archive>]"
    )]
    Unnamed,
    /// An option without its value, or with one that does not read.
    #[error(
        "{0} wants a value: --program <kind>/<name>, --times <a whole number of at least 1>, \
         --archive <archive>"
    )]
    Value(String),
    /// A word the command does not take.
    #[error("rerun does not take {0}")]
    Unknown(String),
}

/// `arguments` read.
///
/// # Errors
///
/// Where they do not read as the usage says.
pub fn read(arguments: &[String]) -> Result<Asked, Misused> {
    let mut named = Vec::new();
    let mut program = None;
    let mut archive = None;
    let mut times = 1;
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "--program" => {
                program = Some(
                    words
                        .next()
                        .ok_or_else(|| Misused::Value(word.clone()))?
                        .clone(),
                );
            }
            "--archive" => {
                archive = Some(PathBuf::from(
                    words.next().ok_or_else(|| Misused::Value(word.clone()))?,
                ));
            }
            "--times" => {
                times = words
                    .next()
                    .and_then(|count| count.parse::<u32>().ok())
                    .filter(|count| *count >= 1)
                    .ok_or_else(|| Misused::Value(word.clone()))?;
            }
            option if option.starts_with("--") => return Err(Misused::Unknown(option.to_owned())),
            _ => named.push(word.clone()),
        }
    }
    match named.as_slice() {
        [run, test] => Ok(Asked {
            run: run.clone(),
            test: test.clone(),
            program,
            times,
            archive,
        }),
        [] | [_] => Err(Misused::Unnamed),
        [_, _, more, ..] => Err(Misused::Unknown(more.clone())),
    }
}

/// The run's directory `run` names, below `runs` where it is no path.
#[must_use]
pub fn directory(run: &str, runs: &Path) -> PathBuf {
    if run.contains('/') {
        PathBuf::from(run)
    } else {
        runs.join(run)
    }
}

/// The command that runs the test `test` of the run `run` -- its
/// directory's name below `target/ci` -- again from the repository's root
/// on the machine that ran it, as this task's usage says it, `--program`
/// and its target where `program` chooses one: the one form a red's
/// repetition is said in, by whatever says it (the first answer,
/// [`crate::first_answer`], among them).
#[must_use]
pub fn line(run: &str, test: &str, program: Option<&str>) -> String {
    program.map_or_else(
        || format!("cargo xtask rerun {run} {test}"),
        |program| format!("cargo xtask rerun {run} {test} --program {program}"),
    )
}

/// Why a test's start is not found in a run's logs, each condition a
/// variant.
#[derive(Debug, thiserror::Error)]
pub enum Unfound {
    /// The run's directory does not read.
    #[error("{} cannot be read", path.display())]
    Record {
        /// The run's directory.
        path: PathBuf,
        /// Why.
        source: std::io::Error,
    },
    /// No test of the name in the record, or in the program chosen.
    #[error("the run's logs name no test {test}{}", chosen(program.as_deref()))]
    NoTest {
        /// The test's name.
        test: String,
        /// The program chosen.
        program: Option<String>,
    },
    /// The test in more than one program, none chosen.
    #[error(
        "the run's logs name {test} in {} programs: choose one with --program ({})",
        programs.len(),
        programs.join(", ")
    )]
    Programs {
        /// The test's name.
        test: String,
        /// The programs.
        programs: Vec<String>,
    },
    /// No start kept of the program.
    #[error("the run kept no start of {file}, which ran {test}")]
    NoStart {
        /// The program's file.
        file: String,
        /// The test's name.
        test: String,
    },
}

/// The start of the program that ran `test` in the run at `run`, in the
/// repository at `root`: the program its jobs' logs name it in
/// ([`logs`]), or `program` among them, by the start the run kept -- each
/// log read as the verdict reads it, so that a program the run did not
/// start, a test's output, names no test.
///
/// # Errors
///
/// Where the run's directory does not read, its logs name the test in no
/// program, in more than one where none is chosen, or the run kept no
/// start of its program.
pub fn start_of(
    run: &Path,
    root: &Path,
    test: &str,
    program: Option<&str>,
) -> Result<Recorded, Unfound> {
    let mut starts = starts(run);
    // Each log read as the verdict reads it: a program the run did not
    // start is a test's output, and names no test of the run's.
    let mut files: Vec<String> = logs(run, root)?
        .iter()
        .map(|said| super::read_against(said, &starts))
        .flat_map(|read| {
            read.tests
                .iter()
                .filter(|ran| ran.name == test)
                .filter_map(|ran| read.programs.get(ran.program))
                .map(|named| named.path.clone())
                .collect::<Vec<_>>()
        })
        .collect();
    files.sort();
    files.dedup();
    // Each program by its target as the runner recorded it from cargo,
    // `<kind>/<name>`; by its file where the run kept no target of it.
    let named = |file: &str| {
        starts
            .get(file)
            .and_then(|start| start.target.as_ref())
            .map_or_else(|| file.to_owned(), ToString::to_string)
    };
    let mut chosen: Vec<(String, String)> = files
        .into_iter()
        .map(|file| (named(&file), file))
        .filter(|(name, _)| program.is_none_or(|program| program == name))
        .collect();
    chosen.sort();
    let file = match chosen.as_slice() {
        [] => {
            return Err(Unfound::NoTest {
                test: test.to_owned(),
                program: program.map(str::to_owned),
            });
        }
        [(_, file)] => file.clone(),
        more => {
            return Err(Unfound::Programs {
                test: test.to_owned(),
                programs: more.iter().map(|(name, _)| name.clone()).collect(),
            });
        }
    };
    starts.remove(&file).ok_or_else(|| Unfound::NoStart {
        file,
        test: test.to_owned(),
    })
}

/// Each job's log of the run at `run`, whole, in the order of their
/// names: a coverage stage's as the run it keeps whole below `root`
/// ([`super::kept_whole`]).
///
/// # Errors
///
/// [`Unfound::Record`]: the run's directory does not read.
pub fn logs(run: &Path, root: &Path) -> Result<Vec<String>, Unfound> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(run)
        .map_err(|source| Unfound::Record {
            path: run.to_owned(),
            source,
        })?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "log"))
        .collect();
    paths.sort();
    Ok(paths
        .iter()
        .filter_map(|path| std::fs::read_to_string(path).ok())
        .map(|said| {
            super::kept_whole(&said, root)
                .and_then(|kept| std::fs::read_to_string(kept).ok())
                .unwrap_or(said)
        })
        .collect())
}

/// The program `start` starts laid out from the archive at `archive` for a
/// repetition in the work tree at `root` -- its tree as Git names the
/// working tree, the toolchain `rustc -vV` says there
/// ([`crate::programs::archive::program_laid`]) -- and what was laid out,
/// said.
///
/// # Errors
///
/// The working tree or the toolchain could not be named, or the archive
/// refused or could not be laid out.
pub fn taken(archive: &Path, start: &Recorded, root: &Path) -> Result<String, Untaken> {
    let tree =
        crate::repository::working_tree(root, &atomos_directories::Directories::of_this_process())
            .map_err(Untaken::Tree)?;
    let toolchain = crate::programs::toolchain_here(root).map_err(Untaken::Toolchain)?;
    let program = Path::new(&start.directory).join(&start.program);
    let key = crate::programs::archive::Key {
        tree,
        toolchain,
        root: root.display().to_string(),
        target: String::new(),
    };
    let laid = crate::programs::archive::program_laid(archive, &program, &key)?;
    Ok(format!(
        "{} laid out from the archive {}, with every file of its {laid} batch(es)",
        program.display(),
        archive.display()
    ))
}

/// Why a program could not be taken from an archive ([`taken`]).
#[derive(Debug, thiserror::Error)]
pub enum Untaken {
    /// The working tree could not be named.
    #[error("the working tree could not be named")]
    Tree(#[source] crate::repository::Error),
    /// The toolchain could not be named.
    #[error("the toolchain could not be named")]
    Toolchain(#[source] crate::programs::Error),
    /// The archive refused, or could not be laid out.
    #[error(transparent)]
    Archive(#[from] crate::programs::archive::Error),
}

/// ` in <program>`, where one is chosen.
fn chosen(program: Option<&str>) -> String {
    program.map_or_else(String::new, |program| format!(" in {program}"))
}

/// The passes in a row at the end of `outcomes`, each `true` for a pass.
#[must_use]
pub fn clean_in_a_row(outcomes: &[bool]) -> u32 {
    let clean = outcomes.iter().rev().take_while(|passed| **passed).count();
    u32::try_from(clean).unwrap_or(u32::MAX)
}

/// What the runs of `test`, `outcomes` each `true` for a pass, came to:
/// how many failed, the passes in a row at the end, and whether those mend
/// a test in quarantine.
#[must_use]
pub fn summary(test: &str, outcomes: &[bool]) -> String {
    let clean = clean_in_a_row(outcomes);
    let failed = outcomes.iter().filter(|passed| !**passed).count();
    let mended = if clean >= MENDED_AFTER {
        format!(
            ": {MENDED_AFTER} in a row, its program run whole as its stage ran it -- its \
             start, its sibling tests, the run's mask; not the stage's load -- the measurement \
             that mends a test in quarantine (decision 0259 \u{a7}9)"
        )
    } else {
        String::new()
    };
    format!(
        "{test} failed {failed} of {} runs, and passed the last {clean} in a row{mended}",
        outcomes.len()
    )
}

/// `cargo xtask rerun`.
pub fn main(arguments: &[String], output: &Output) -> ExitCode {
    // The mask and the limit of descriptors every program of a run starts
    // with.
    crate::process::fixed_mask();
    crate::process::fixed_descriptors();
    let asked = match read(arguments) {
        Ok(asked) => asked,
        Err(error) => {
            output.error(&error.to_string());
            return ExitCode::from(crate::task::USAGE);
        }
    };
    let run = directory(&asked.run, &runs());
    // The repository the run is of, whose build directory a coverage
    // stage keeps its whole run in.
    let here = std::env::current_dir().unwrap_or_default();
    let root = crate::repository::root(&here).unwrap_or(here);
    let start = match start_of(&run, &root, &asked.test, asked.program.as_deref()) {
        Ok(start) => start,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return ExitCode::FAILURE;
        }
    };
    let laid = asked
        .archive
        .as_deref()
        .map(|archive| taken(archive, &start, &root))
        .transpose();
    match laid {
        Ok(said) => said.iter().for_each(|said| output.note(said)),
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return ExitCode::FAILURE;
        }
    }
    let profiles = run.join("repeated");
    let _ = std::fs::create_dir_all(&profiles);
    let stop = Arc::new(AtomicBool::new(false));
    let mut outcomes = Vec::new();
    for time in 1..=asked.times {
        let said = whole(&start, &profiles)
            .until(Arc::clone(&stop))
            .output(REPETITION_WITHIN);
        let printed = said.as_ref().map_or_else(
            |_| String::new(),
            |said| String::from_utf8_lossy(&said.output).into_owned(),
        );
        // The named test's own result line: a sibling that fails beside it
        // fails its program, not it.
        let passed = super::repetition(&printed, &asked.test, true).is_none();
        outcomes.push(passed);
        output.note(&format!(
            "{} run {time} of {}: {}",
            asked.test,
            asked.times,
            if passed { "passed" } else { "failed" }
        ));
        if !passed && let Ok(said) = said {
            output.relayed(&said.output);
            output.relayed(&said.errors);
        }
    }
    output.note(&summary(&asked.test, &outcomes));
    if outcomes.iter().all(|passed| *passed) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Asked, Misused, clean_in_a_row, directory, read, start_of, summary, taken};

    fn words(said: &[&str]) -> Vec<String> {
        said.iter().map(|word| (*word).to_owned()).collect()
    }

    /// Verifies: REQ-CI-605. Technique: equivalence partitioning of the
    /// command line -- the run and test alone, both options, each option
    /// without its value or with one that does not read, too few and too
    /// many names, an unknown option. Oracle: the usage it states.
    #[test]
    fn the_command_line_reads_as_its_usage_says() {
        assert_eq!(
            read(&words(&["r1", "a::b"])),
            Ok(Asked {
                run: "r1".to_owned(),
                test: "a::b".to_owned(),
                program: None,
                times: 1,
                archive: None,
            })
        );
        assert_eq!(
            read(&words(&[
                "--times",
                "300",
                "r1",
                "--program",
                "test/window",
                "a::b"
            ])),
            Ok(Asked {
                run: "r1".to_owned(),
                test: "a::b".to_owned(),
                program: Some("test/window".to_owned()),
                times: 300,
                archive: None,
            })
        );
        assert_eq!(read(&words(&["r1"])), Err(Misused::Unnamed));
        assert_eq!(
            read(&words(&["r1", "a", "b"])),
            Err(Misused::Unknown("b".to_owned()))
        );
        assert_eq!(
            read(&words(&["r1", "a", "--times", "0"])),
            Err(Misused::Value("--times".to_owned()))
        );
        assert_eq!(
            read(&words(&["r1", "a", "--program"])),
            Err(Misused::Value("--program".to_owned()))
        );
        assert_eq!(
            read(&words(&["r1", "a", "--seed"])),
            Err(Misused::Unknown("--seed".to_owned()))
        );
        assert_eq!(
            read(&words(&["r1", "a", "--archive", "/r/archive/affected"]))
                .map(|asked| asked.archive),
            Ok(Some(std::path::PathBuf::from("/r/archive/affected")))
        );
        assert_eq!(
            read(&words(&["r1", "a", "--archive"])),
            Err(Misused::Value("--archive".to_owned()))
        );
    }

    // Requirement: REQ-CI-6168, a red of a part repeats on another machine
    // than the one it ran on: its program laid out from the archive the
    // run took it from, at the very path it ran from, and started as its
    // stage started it, failing as it failed; an archive of another tree
    // than the working tree's is refused, and one that starts no such
    // program too. Technique: scenario, the machine that ran it and
    // another without its build, and a breaker each. Oracle: the test's own
    // result line, and the refusals' words.
    #[test]
    fn a_red_repeats_on_another_machine_from_the_archive_of_its_run() {
        use std::collections::BTreeMap;

        use crate::programs::archive::{Key, archived};
        use crate::programs::recorded::{self, Recorded};
        use crate::programs::schedule::StepLine;

        let place = tempfile::tempdir().expect("a directory of the test's own");
        let root = place.path().join("w");
        std::fs::create_dir_all(&root).expect("made");
        let git = |arguments: &[&str]| {
            crate::repository::asked(&root, arguments, None)
                .unwrap_or_else(|error| panic!("git {arguments:?}: {}", atomos_error::said(&error)))
        };
        git(&["init", "-q", "-b", "develop"]);
        std::fs::write(root.join("a.rs"), "the tree's source").expect("written");
        // The build is no part of the tree, as the repository's own.
        std::fs::write(root.join(".gitignore"), "/built/\n").expect("written");
        git(&["add", "."]);
        // The red's program, as the part's run built and started it.
        let program = root.join("built/deps/a-1");
        std::fs::create_dir_all(program.parent().expect("its directory")).expect("made");
        atomos_testkit::executable::write(
            &program,
            "#!/bin/sh\nprintf 'running 1 test\\ntest a::b ... FAILED\\n'\nexit 101\n",
            0o755,
        );
        let start = Recorded::new(
            program.display().to_string(),
            Vec::new(),
            root.display().to_string(),
            BTreeMap::from([("PATH".to_owned(), "/usr/bin:/bin".to_owned())]),
        );
        let recording = place.path().join("0.recorded");
        recorded::write(&recording, std::slice::from_ref(&start)).expect("recorded");
        let tree = crate::repository::working_tree(
            &root,
            &atomos_directories::Directories::of_this_process(),
        )
        .expect("the working tree");
        let key = Key {
            tree,
            toolchain: crate::programs::toolchain_here(&root).expect("the toolchain"),
            root: root.display().to_string(),
            target: root.join("built").display().to_string(),
        };
        let archive = place.path().join("archive").join("affected");
        let line = StepLine {
            number: "0".to_owned(),
            deadline: atomos_testkit::timeout::Timeout::Start.duration(),
            recorded: recording,
            network: crate::programs::bound::Network::Machine,
        };
        archived(
            &archive,
            "affected/1-1",
            &[line],
            &key,
            &[],
            &BTreeMap::new(),
        )
        .expect("archived");
        // The other machine: the tree at the same place, no build.
        std::fs::remove_dir_all(root.join("built")).expect("removed");
        let said = taken(&archive, &start, &root).expect("laid out");
        assert!(
            said.contains("with every file of its 1 batch(es)"),
            "{said}"
        );
        let profiles = place.path().join("repeated");
        let ran = super::super::whole(&start, &profiles)
            .output(atomos_testkit::timeout::Timeout::Start.duration())
            .expect("repeated");
        assert!(!ran.exit.success());
        assert!(
            String::from_utf8_lossy(&ran.output).contains("test a::b ... FAILED"),
            "{ran:?}"
        );
        // An archive that starts no such program, and another tree.
        let other = Recorded::new(
            root.join("built/deps/b-2").display().to_string(),
            Vec::new(),
            root.display().to_string(),
            BTreeMap::new(),
        );
        let refused = atomos_error::said(&taken(&archive, &other, &root).expect_err("refused"));
        assert!(refused.contains("holds no batch"), "{refused}");
        std::fs::write(root.join("a.rs"), "another tree's source").expect("written");
        git(&["add", "."]);
        let refused = atomos_error::said(&taken(&archive, &start, &root).expect_err("refused"));
        assert!(
            refused.contains("built for another run than this: the tree is"),
            "{refused}"
        );
    }

    /// Verifies: REQ-CI-605. Technique: boundary values -- no run, a
    /// failure last, passes after a failure, all passes. Oracle: the
    /// definition, passes counted back from the last run.
    #[test]
    fn the_clean_runs_are_counted_back_from_the_last() {
        assert_eq!(clean_in_a_row(&[]), 0);
        assert_eq!(clean_in_a_row(&[true, false]), 0);
        assert_eq!(clean_in_a_row(&[false, true, true]), 2);
        assert_eq!(clean_in_a_row(&[true; 300]), 300);
    }

    /// Verifies: REQ-CI-605. Technique: boundary values at 299 and 300
    /// passes in a row, and a failure among them. Oracle: decision 0259
    /// §9 -- 300 passes in a row mend a test in quarantine, 299 do not.
    #[test]
    fn three_hundred_passes_in_a_row_are_said_to_mend_and_299_are_not() {
        let mut outcomes = vec![false];
        outcomes.extend([true; 299]);
        assert_eq!(
            summary("a::b", &outcomes),
            "a::b failed 1 of 300 runs, and passed the last 299 in a row"
        );
        outcomes.push(true);
        let mended = summary("a::b", &outcomes);
        assert!(
            mended.starts_with(
                "a::b failed 1 of 301 runs, and passed the last 300 in a row: 300 in a row"
            ),
            "{mended}"
        );
        assert!(mended.contains("mends a test in quarantine"), "{mended}");
    }

    /// Verifies: REQ-CI-6128. Technique: equivalence partitioning -- a
    /// test its run's logs name in one program, and one a program chooses.
    /// Oracle: the usage, whose reader takes each line back as asked.
    #[test]
    fn a_repetition_is_said_in_the_usage_s_form() {
        let said = super::line("1-2", "a::b", None);
        assert_eq!(said, "cargo xtask rerun 1-2 a::b");
        let chosen = super::line("1-2", "a::b", Some("test/window"));
        assert_eq!(chosen, "cargo xtask rerun 1-2 a::b --program test/window");
        for (line, program) in [(said, None), (chosen, Some("test/window".to_owned()))] {
            let words: Vec<String> = line.split(' ').skip(3).map(str::to_owned).collect();
            assert_eq!(
                read(&words),
                Ok(Asked {
                    run: "1-2".to_owned(),
                    test: "a::b".to_owned(),
                    program,
                    times: 1,
                    archive: None,
                })
            );
        }
    }

    /// Verifies: REQ-CI-605. Technique: equivalence partitioning of the
    /// run's name -- a directory's name and a path. Oracle: the usage.
    #[test]
    fn a_run_is_named_by_its_directory_or_a_path() {
        assert_eq!(
            directory("20261223T2000Z-abc", Path::new("/t/ci")),
            Path::new("/t/ci/20261223T2000Z-abc")
        );
        assert_eq!(
            directory("/else/run", Path::new("/t/ci")),
            Path::new("/else/run")
        );
    }

    /// Verifies: REQ-CI-605, REQ-CI-602. Technique: scenario over a run's
    /// directory -- the test in one program, in two, in none, chosen by its
    /// program, in a coverage stage's run kept whole, in a program the run
    /// did not start, and in a run that kept no start. Oracle: the run as
    /// the driver leaves it (each job's log, `programs/*.recorded`),
    /// libtest's lines in a log, and the verdict's reading of them: a
    /// program the run did not start names no test of the run's.
    #[test]
    fn a_test_s_start_is_found_by_its_run_s_logs() {
        let run = tempfile::tempdir().expect("a directory");
        let root = tempfile::tempdir().expect("a directory");
        std::fs::write(
            run.path().join("affected-legacy.log"),
            "     Running /w/window-01\ntest opens ... ok\ntest both ... ok\n     \
             Running /w/other-02\ntest both ... ok\n     Running /w/gone-03\ntest lost ... ok\n",
        )
        .expect("written");
        // A coverage stage names its tests in the run it keeps whole.
        std::fs::write(
            run.path().join("coverage-legacy.log"),
            "the whole run is kept in target/coverage-failed-1.log\n",
        )
        .expect("written");
        std::fs::create_dir(root.path().join("target")).expect("made");
        std::fs::write(
            root.path().join("target/coverage-failed-1.log"),
            "     Running /w/window-01\ntest kept ... ok\n",
        )
        .expect("written");
        let start_of = |run: &Path, test: &str, program| start_of(run, root.path(), test, program);
        std::fs::create_dir(run.path().join("programs")).expect("made");
        std::fs::write(
            run.path().join("programs/1-a-0.recorded"),
            "{\"program\":\"/w/window-01\",\"arguments\":[],\"directory\":\"/w\",\"environment\":{},\
             \"target\":\"test/window\"}\n\
             {\"program\":\"/w/other-02\",\"arguments\":[],\"directory\":\"/w\",\"environment\":{},\
             \"target\":\"lib/other\"}\n",
        )
        .expect("written");
        let found = start_of(run.path(), "opens", None).expect("found");
        assert_eq!(found.program, "/w/window-01");
        let kept = start_of(run.path(), "kept", None).expect("found");
        assert_eq!(kept.program, "/w/window-01");
        let said = atomos_error::said(&start_of(run.path(), "both", None).expect_err("ambiguous"));
        assert!(said.contains("in 2 programs"), "{said}");
        assert!(said.contains("lib/other, test/window"), "{said}");
        // A program is chosen by the target the runner recorded of it,
        // never by its file's name.
        assert_eq!(
            start_of(run.path(), "both", Some("lib/other"))
                .expect("chosen")
                .program,
            "/w/other-02"
        );
        let said =
            atomos_error::said(&start_of(run.path(), "both", Some("other")).expect_err("a stem"));
        assert!(said.contains("name no test both in other"), "{said}");
        let said = atomos_error::said(
            &start_of(run.path(), "none", Some("test/window")).expect_err("none"),
        );
        assert!(said.contains("name no test none in test/window"), "{said}");
        // A program the run did not start is a test's output: it names no
        // test of the run's.
        let said = atomos_error::said(
            &start_of(run.path(), "lost", Some("/w/gone-03")).expect_err("not started"),
        );
        assert!(said.contains("name no test lost in /w/gone-03"), "{said}");
        // A run that kept no start: its logs' programs are its own, and the
        // one named has no start to run it by.
        let unkept = tempfile::tempdir().expect("a directory");
        std::fs::write(
            unkept.path().join("affected-legacy.log"),
            "     Running /w/gone-03\ntest lost ... ok\n",
        )
        .expect("written");
        let said =
            atomos_error::said(&start_of(unkept.path(), "lost", None).expect_err("not kept"));
        assert!(said.contains("kept no start of /w/gone-03"), "{said}");
        let said = atomos_error::said(
            &start_of(&run.path().join("absent"), "x", None).expect_err("no record"),
        );
        assert!(said.contains("cannot be read"), "{said}");
    }

    /// Verifies: REQ-CI-605. Technique: scenario through the task's whole
    /// path -- a test passing twice in its program run whole while a
    /// sibling fails beside it, a program that fails and is said, a
    /// test the run's logs do not name, and a command line that does not
    /// read.
    /// Oracle: the usage's exit codes, 0 every run passed, 1 one failed or
    /// the test cannot be found, 3 a usage error.
    #[test]
    fn the_task_runs_a_recorded_test_again_and_says_how_it_came_out() {
        let run = tempfile::tempdir().expect("a directory");
        let passes = run.path().join("passes-01");
        let gone = run.path().join("gone-04");
        atomos_testkit::executable::write(
            &passes,
            "#!/bin/bash\necho 'test opens ... ok'\necho 'test beside ... FAILED'\nexit 101\n",
            0o755,
        );
        std::fs::write(
            run.path().join("affected-legacy.log"),
            format!(
                "     Running {}\ntest opens ... ok\n     Running /usr/bin/false\ntest closes ... ok\n     \
                 Running {}\ntest lost ... ok\n",
                passes.display(),
                gone.display()
            ),
        )
        .expect("written");
        std::fs::create_dir(run.path().join("programs")).expect("made");
        std::fs::write(
            run.path().join("programs/1-a-0.recorded"),
            format!(
                "{{\"program\":\"{}\",\"arguments\":[],\"directory\":\"/\",\"environment\":{{}}}}\n\
                 {{\"program\":\"/usr/bin/false\",\"arguments\":[],\"directory\":\"/\",\"environment\":{{}}}}\n\
                 {{\"program\":\"{}\",\"arguments\":[],\"directory\":\"/\",\"environment\":{{}}}}\n",
                passes.display(),
                gone.display()
            ),
        )
        .expect("written");
        let path = run.path().display().to_string();
        // Asked as the workspace's task is, through its one entry, what it
        // says kept.
        let (output, _kept) = atomos_output::Output::kept(false);
        let code = |words: &[&str]| {
            format!(
                "{:?}",
                crate::task::dispatch(
                    ["xtask", "rerun"]
                        .iter()
                        .chain(words)
                        .map(Into::into)
                        .collect(),
                    &output
                )
            )
        };
        let exit = |code: u8| format!("{:?}", std::process::ExitCode::from(code));
        // Its program run whole, a sibling failing beside it: the named
        // test's own line says it passed.
        assert_eq!(code(&[&path, "opens", "--times", "2"]), exit(0));
        assert_eq!(code(&[&path, "closes"]), exit(1));
        // A program that cannot be started fails each run.
        assert_eq!(code(&[&path, "lost"]), exit(1));
        assert_eq!(code(&[&path, "nothing"]), exit(1));
        // An archive that is not there lays nothing out, and runs nothing.
        let archive = run.path().join("archive").display().to_string();
        assert_eq!(code(&[&path, "opens", "--archive", &archive]), exit(1));
        assert_eq!(code(&[&path]), exit(3));
        // The runs of the repository the test is asked in, from its
        // crate's directory as from its root.
        let root =
            crate::repository::root(&std::env::current_dir().expect("here")).expect("a repository");
        let target = std::env::var_os("CARGO_TARGET_DIR")
            .filter(|directory| !directory.is_empty())
            .map_or_else(|| root.join("target"), std::path::PathBuf::from);
        assert_eq!(super::runs(), target.join("ci"));
    }
}

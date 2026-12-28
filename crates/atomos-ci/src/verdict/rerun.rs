// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask rerun <run> <test> [--program <kind>/<name>] [--times <n>]
//! [--condition <row> [--seed <seed>]]`: a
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
//! `--condition <row>` runs it under a row of the flakes stage's conditions
//! ([`crate::flakes::conditions::ROWS`]) as the stage's round did -- its
//! thread count, zone, mask, network, temporary directory's file system,
//! soft limit of open files and its buses' delays, and what the
//! machine-bound list holds of its program as the rounds held it -- the
//! start the flakes stage kept of each program it failed a test of
//! apart from the runner's (`flakes-rerun/`) found as a job's, so
//! a run of that stage alone is rerun as well, through the driver's
//! own program, `cargo xtask flakes enter` ([`crate::flakes::enter`]), and
//! `--seed <seed>` the seed a failure said its row drew from, which the
//! buses' row needs: so the one rerun a failure of the rounds names
//! ([`crate::flakes::again`]) meets the test where it failed. The starved
//! row's windows need the job's delegated control group, which the stage
//! alone lays: that row is run again by the stage's own variables
//! (`ATOMOS_FLAKES_SEED`, `ATOMOS_FLAKES_ROWS`, [`crate::flakes`]).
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
    runs_of(&root)
}

/// The runs' directory of the repository at `root`, `target/ci` beneath
/// its target directory, as a run places it ([`crate::task::run_directory`]).
#[must_use]
pub fn runs_of(root: &Path) -> PathBuf {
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
    /// The row of the flakes stage's conditions it is run under, where
    /// named, by number from one.
    pub condition: Option<usize>,
    /// The seed the row draws from, where named.
    pub seed: Option<String>,
}

/// A command line of `rerun` that does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// No run, or no test, named.
    #[error(
        "name the run and the test: cargo xtask rerun <run> <test> [--program <kind>/<name>] [--times <n>] [--condition <row> [--seed <seed>]]"
    )]
    Unnamed,
    /// An option without its value, or with one that does not read.
    #[error(
        "{0} wants a value: --program <kind>/<name>, --times <a whole number of at least 1>, --condition <a row of the flakes stage's, 1 to {rows}>, --seed <the seed a failure said>",
        rows = crate::flakes::conditions::ROWS.len()
    )]
    Value(String),
    /// A seed without the row it is drawn for.
    #[error("--seed is drawn from by a row: name it with --condition <row>")]
    Unrowed,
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
    let mut times = 1;
    let mut condition = None;
    let mut seed = None;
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
            "--times" => {
                times = words
                    .next()
                    .and_then(|count| count.parse::<u32>().ok())
                    .filter(|count| *count >= 1)
                    .ok_or_else(|| Misused::Value(word.clone()))?;
            }
            "--condition" => {
                condition = Some(
                    words
                        .next()
                        .and_then(|row| row.parse::<usize>().ok())
                        .filter(|row| (1..=crate::flakes::conditions::ROWS.len()).contains(row))
                        .ok_or_else(|| Misused::Value(word.clone()))?,
                );
            }
            "--seed" => {
                seed = Some(
                    words
                        .next()
                        .ok_or_else(|| Misused::Value(word.clone()))?
                        .clone(),
                );
            }
            option if option.starts_with("--") => return Err(Misused::Unknown(option.to_owned())),
            _ => named.push(word.clone()),
        }
    }
    if seed.is_some() && condition.is_none() {
        return Err(Misused::Unrowed);
    }
    match named.as_slice() {
        [run, test] => Ok(Asked {
            run: run.clone(),
            test: test.clone(),
            program,
            times,
            condition,
            seed,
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
/// ([`logs`]), or `program` among them, by the start the run kept -- and,
/// where a rerun under a row asks it, by what the flakes stage kept for
/// its reruns in `kept` ([`crate::flakes::KEPT_FOR_RERUN`]): its failed
/// rounds' logs beside the jobs', and its starts, as the rounds made them,
/// in place of the runner's. No other reader of the run sees those.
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
    (program, kept): (Option<&str>, Option<&Path>),
) -> Result<Recorded, Unfound> {
    let mut said = logs(run, root)?;
    let mut starts = starts(run);
    if let Some(kept) = kept.filter(|kept| kept.is_dir()) {
        said.extend(logs(kept, root)?);
        starts.extend(super::starts(kept));
    }
    let mut files: Vec<String> = said
        .iter()
        .map(|said| super::log::read(said))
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

/// Why a test cannot be run again under the row asked.
#[derive(Debug, thiserror::Error)]
pub enum Unconditioned {
    /// The starved row, whose windows only the stage's job lays.
    #[error(
        "row {row} starves its program in windows of a control group the stage's job is delegated, \
         which a rerun is not: run the stage's rounds again with the failure's seed and row \
         (ATOMOS_FLAKES_SEED, ATOMOS_FLAKES_ROWS={row}, ATOMOS_FLAKES_PROGRAMS)"
    )]
    Starved {
        /// The row.
        row: usize,
    },
    /// The buses' row without the seed its delays were drawn from.
    #[error(
        "row {row} draws its buses' delays from a seed: name the one the failure said, --seed <seed>"
    )]
    Unseeded {
        /// The row.
        row: usize,
    },
    /// The row's temporary directory could not be had.
    #[error("the row's temporary directory could not be had")]
    Temporary(#[source] crate::flakes::Error),
    /// The driver's own program could not be found.
    #[error("the driver's own program, which sets a row's conditions, could not be found")]
    Own(#[source] std::io::Error),
    /// The machine-bound list could not be read.
    #[error(
        "the machine-bound list, which holds tests to the machine's network, could not be read"
    )]
    Listed(#[source] crate::flakes::Error),
    /// A test the machine-bound list holds to the machine's network, asked
    /// under a row that gives its program a network of its own.
    #[error(
        "{test} is held to the machine's network by {list}, which row {row} gives its program one of its own in place of: the row's rounds left it out",
        list = crate::flakes::bound::LIST
    )]
    Bound {
        /// The row.
        row: usize,
        /// The test.
        test: String,
    },
}

/// The conditions row `row` sets on a program, as the stage's round set
/// them, its buses' delays drawn from `seed` and its temporary directory
/// `temporary`, where the row takes them, and no network of its own where
/// the machine-bound list holds the program whole (`bound`); with the
/// thread count it asks.
///
/// # Errors
///
/// [`Unconditioned::Starved`] for the starved row; [`Unconditioned::Unseeded`]
/// for the buses' row without a seed.
pub fn conditions_of(
    row: usize,
    seed: Option<&str>,
    temporary: Option<&Path>,
    bound: Option<&crate::flakes::bound::Bound>,
) -> Result<
    (
        crate::flakes::enter::Conditions,
        crate::flakes::conditions::Threads,
    ),
    Unconditioned,
> {
    let condition = crate::flakes::conditions::ROWS[row - 1];
    if condition.starved {
        return Err(Unconditioned::Starved { row });
    }
    let bus_delays = if condition.bus_delays {
        Some(seed.ok_or(Unconditioned::Unseeded { row })?.to_owned())
    } else {
        None
    };
    Ok((
        crate::flakes::enter::Conditions {
            group: None,
            umask: Some(condition.umask),
            network: (condition.network && bound != Some(&crate::flakes::bound::Bound::Whole))
                .then_some(crate::flakes::conditions::OWN_PORTS),
            zone: Some(condition.zone.to_owned()),
            temporary: temporary.map(Path::to_path_buf),
            descriptors: condition.descriptors,
            bus_delays,
        },
        condition.threads,
    ))
}

/// `start` run whole under `conditions` by the driver's program `enter`
/// (`cargo xtask flakes enter`), its thread count `threads` on a machine
/// of `processors` in place of any it was handed, its profiles written
/// into `profiles`.
#[must_use]
pub fn entered(
    start: &Recorded,
    (enter, conditions): (&Path, &crate::flakes::enter::Conditions),
    (threads, processors): (crate::flakes::conditions::Threads, usize),
    profiles: &Path,
) -> crate::process::Program {
    let mut arguments: Vec<String> = start
        .arguments
        .iter()
        .filter(|argument| !argument.starts_with("--test-threads"))
        .cloned()
        .collect();
    if let Some(count) = threads.asked(processors) {
        arguments.push(format!("--test-threads={count}"));
    }
    let program = start
        .environment
        .iter()
        .fold(
            crate::process::Program::new(enter),
            |program, (key, value)| program.env(key, value),
        )
        .args(conditions.words())
        .arg(&start.program)
        .args(arguments)
        .current_dir(&start.directory);
    program.env("LLVM_PROFILE_FILE", profiles.join("repeated-%p-%m.profraw"))
}

/// The program each run of `asked` starts: `start` whole, or under the
/// condition it names, in a temporary directory of the row's place it
/// holds in `made`, and as the rounds started it where the machine-bound
/// list `bound` holds it: on the machine's network whole, or its listed
/// tests left out under a network of its own.
///
/// # Errors
///
/// [`Unconditioned`]: the row cannot be met here.
fn program_of(
    asked: &Asked,
    (start, bound): (&Recorded, &crate::flakes::bound::Listed),
    profiles: &Path,
    made: &mut Option<atomos_syscall_process::temporary::TemporaryDirectory>,
) -> Result<crate::process::Program, Unconditioned> {
    let Some(row) = asked.condition else {
        return Ok(whole(start, profiles));
    };
    let listed = start
        .environment
        .get("CARGO_PKG_NAME")
        .zip(start.target.as_ref())
        .and_then(|(krate, target)| bound.get(&(krate.clone(), target.to_string())));
    if made.is_none() {
        *made = crate::flakes::places::on_the_places(&[row])
            .map_err(Unconditioned::Temporary)?
            .pop()
            .map(|(_, made)| made);
    }
    let (conditions, threads) = conditions_of(
        row,
        asked.seed.as_deref(),
        made.as_ref()
            .map(atomos_syscall_process::temporary::TemporaryDirectory::path),
        listed,
    )?;
    let start = left_out(start, &conditions, listed, (&asked.test, row))?;
    let processors = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let enter = std::env::current_exe().map_err(Unconditioned::Own)?;
    Ok(entered(
        &start,
        (&enter, &conditions),
        (threads, processors),
        profiles,
    ))
}

/// `start` with the tests the machine-bound list holds of it (`listed`)
/// left out where `conditions` give it a network of its own, as the
/// rounds left them out ([`crate::flakes::rounds`]).
///
/// # Errors
///
/// [`Unconditioned::Bound`]: the test asked, `test` under row `row`, is
/// one of them.
pub fn left_out(
    start: &Recorded,
    conditions: &crate::flakes::enter::Conditions,
    listed: Option<&crate::flakes::bound::Bound>,
    (test, row): (&str, usize),
) -> Result<Recorded, Unconditioned> {
    let mut start = start.clone();
    if conditions.network.is_some()
        && let Some(crate::flakes::bound::Bound::Tests(tests)) = listed
    {
        if tests.iter().any(|bound| bound == test) {
            return Err(Unconditioned::Bound {
                row,
                test: test.to_owned(),
            });
        }
        for bound in tests {
            start.arguments.extend(["--skip".to_owned(), bound.clone()]);
        }
    }
    Ok(start)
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
    // What the flakes stage kept for a rerun under one of its rows.
    let kept = asked
        .condition
        .map(|_| run.join(crate::flakes::KEPT_FOR_RERUN));
    let start = match start_of(
        &run,
        &root,
        &asked.test,
        (asked.program.as_deref(), kept.as_deref()),
    ) {
        Ok(start) => start,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return ExitCode::FAILURE;
        }
    };
    // The machine-bound list, which a row's network leaves out of it.
    let bound = match asked.condition.map(|_| crate::flakes::machine_bound(&root)) {
        None => crate::flakes::bound::Listed::new(),
        Some(Ok(bound)) => bound,
        Some(Err(error)) => {
            output.error(&atomos_error::said(&Unconditioned::Listed(error)));
            return ExitCode::FAILURE;
        }
    };
    let profiles = run.join("repeated");
    let _ = std::fs::create_dir_all(&profiles);
    let stop = Arc::new(AtomicBool::new(false));
    let mut outcomes = Vec::new();
    // The row's temporary directory, made once, removed at the end.
    let mut made = None;
    for time in 1..=asked.times {
        let program = match program_of(&asked, (&start, &bound), &profiles, &mut made) {
            Ok(program) => program,
            Err(error) => {
                output.error(&atomos_error::said(&error));
                return ExitCode::FAILURE;
            }
        };
        let said = program.until(Arc::clone(&stop)).output(REPETITION_WITHIN);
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

    use super::{
        Asked, Misused, Recorded, Unconditioned, clean_in_a_row, conditions_of, directory, entered,
        left_out, read, start_of, summary,
    };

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
                condition: None,
                seed: None,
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
                condition: None,
                seed: None,
            })
        );
        assert_eq!(
            read(&words(&[
                "r1",
                "a",
                "--condition",
                "11",
                "--seed",
                "s/11.1/x test/a"
            ])),
            Ok(Asked {
                run: "r1".to_owned(),
                test: "a".to_owned(),
                program: None,
                times: 1,
                condition: Some(11),
                seed: Some("s/11.1/x test/a".to_owned()),
            })
        );
        for wrong in ["0", "12", "one"] {
            assert_eq!(
                read(&words(&["r1", "a", "--condition", wrong])),
                Err(Misused::Value("--condition".to_owned())),
                "{wrong}"
            );
        }
        assert_eq!(
            read(&words(&["r1", "a", "--seed"])),
            Err(Misused::Value("--seed".to_owned()))
        );
        assert_eq!(
            read(&words(&["r1", "a", "--seed", "s"])),
            Err(Misused::Unrowed)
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
            read(&words(&["r1", "a", "--speed"])),
            Err(Misused::Unknown("--speed".to_owned()))
        );
    }

    /// Verifies: REQ-CI-605, REQ-CI-655. Technique: decision table over the
    /// rows. Oracle: the flakes stage's table -- each row's conditions as
    /// its round sets them, the starved row refused for want of the job's
    /// group, the buses' row for want of its seed; the program started by
    /// the driver's own, under them, its thread count the row's in place of
    /// the one it was handed.
    #[test]
    fn a_test_is_run_again_under_a_row_of_the_flakes_stage_s_conditions() {
        let place = Path::new("/srv/flakes-xfs/f0");
        let (xfs, threads) = conditions_of(8, None, Some(place), None).expect("met");
        assert_eq!(
            xfs,
            crate::flakes::enter::Conditions {
                group: None,
                umask: Some(0o022),
                network: None,
                zone: Some("UTC".to_owned()),
                temporary: Some(place.to_path_buf()),
                descriptors: None,
                bus_delays: None,
            }
        );
        assert_eq!(threads, crate::flakes::conditions::Threads::Own);
        let (few, _) = conditions_of(10, None, None, None).expect("met");
        assert_eq!(few.descriptors, Some(1_024));
        let (network, threads) = conditions_of(6, None, None, None).expect("met");
        assert_eq!(network.network, Some(crate::flakes::conditions::OWN_PORTS));
        assert_eq!(threads, crate::flakes::conditions::Threads::Own);
        let (delayed, _) = conditions_of(11, Some("s/11.1/x test/a"), None, None).expect("met");
        assert_eq!(delayed.bus_delays.as_deref(), Some("s/11.1/x test/a"));
        assert!(matches!(
            conditions_of(11, None, None, None),
            Err(Unconditioned::Unseeded { row: 11 })
        ));
        let starved = conditions_of(7, Some("s"), None, None).expect_err("starved");
        assert!(
            atomos_error::said(&starved).contains("ATOMOS_FLAKES_ROWS=7"),
            "{}",
            atomos_error::said(&starved)
        );
        let (one, threads) = conditions_of(2, None, None, None).expect("met");
        let start = Recorded {
            program: "/w/window-01".to_owned(),
            arguments: vec!["--test-threads=8".to_owned(), "--nocapture".to_owned()],
            directory: "/w".to_owned(),
            environment: std::collections::BTreeMap::from([("A".to_owned(), "b".to_owned())]),
            built: std::collections::BTreeMap::new(),
            target: None,
        };
        let said = entered(
            &start,
            (Path::new("/x/atomos-xtask"), &one),
            (threads, 4),
            Path::new("/p"),
        )
        .said();
        assert_eq!(
            said,
            "/x/atomos-xtask flakes enter --umask 002 --zone Pacific/Kiritimati -- /w/window-01 --nocapture --test-threads=1"
        );
    }

    /// Verifies: REQ-CI-605, REQ-CI-655. Technique: decision table over
    /// what the machine-bound list holds of the program and the row's
    /// network. Oracle: the rounds' own rule ([`crate::flakes::rounds`]) --
    /// a program held whole keeps the machine's network, a program's held
    /// tests are left out under a network of its own and run on the
    /// machine's, and a held test is not asked under a network of its own.
    #[test]
    fn a_rerun_leaves_the_machine_bound_tests_as_the_rounds_did() {
        use crate::flakes::bound::Bound;

        let whole = Bound::Whole;
        let (kept, _) = conditions_of(6, None, None, Some(&whole)).expect("met");
        assert_eq!(kept.network, None);
        let tests = Bound::Tests(vec!["binds".to_owned()]);
        let (own, _) = conditions_of(6, None, None, Some(&tests)).expect("met");
        assert_eq!(own.network, Some(crate::flakes::conditions::OWN_PORTS));
        let start = Recorded {
            program: "/w/net-01".to_owned(),
            arguments: vec!["--nocapture".to_owned()],
            directory: "/w".to_owned(),
            environment: std::collections::BTreeMap::new(),
            built: std::collections::BTreeMap::new(),
            target: None,
        };
        let left = left_out(&start, &own, Some(&tests), ("answers", 6)).expect("left out");
        assert_eq!(left.arguments, ["--nocapture", "--skip", "binds"]);
        let (machine, _) = conditions_of(2, None, None, Some(&tests)).expect("met");
        let all = left_out(&start, &machine, Some(&tests), ("binds", 2)).expect("whole");
        assert_eq!(all.arguments, ["--nocapture"]);
        let refused = left_out(&start, &own, Some(&tests), ("binds", 6)).expect_err("bound");
        assert!(
            atomos_error::said(&refused).starts_with(
                "binds is held to the machine's network by ci/machine-bound.tsv, which row 6"
            ),
            "{}",
            atomos_error::said(&refused)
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
                    condition: None,
                    seed: None,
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

    /// Verifies: REQ-CI-605. Technique: scenario over a run's directory --
    /// the test in one program, in two, in none, chosen by its program, in
    /// a coverage stage's run kept whole, and a program whose start was not
    /// kept. Oracle: the run as the driver leaves it (each job's log,
    /// `programs/*.recorded`) and libtest's lines in a log.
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
        let start_of =
            |run: &Path, test: &str, program| start_of(run, root.path(), test, (program, None));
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
        // A program the run kept no start of is named by its file.
        let said = atomos_error::said(
            &start_of(run.path(), "lost", Some("/w/gone-03")).expect_err("not kept"),
        );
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

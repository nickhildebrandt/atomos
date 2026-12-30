// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask test --record RUN --only TEST [--job JOB] [--program
//! KIND/NAME|FILE] [--times COUNT] [--condition ROW [--seed SEED]]`: a test
//! of a run's record run again as its stage ran it -- its program whole, as
//! cargo started it in that run, its arguments, its directory, its whole
//! environment and so its thread count, zone and seed ([`super::whole`]),
//! its sibling tests beside it, under the mask every program of a run
//! starts with -- `COUNT` times, the named test's own result line read each
//! time, each outcome said, and how many passed in a row at the end. Run
//! 300 times, it is the measurement that mends a test in quarantine
//! (decision 0259 §9: 300 passes in a row under the condition it failed
//! under); the stage's load is no part of what it reproduces, and the
//! summary says so.
//!
//! The run is named by its directory's name below the build directory's
//! `ci/` ([`crate::run_directory::runs`]), or by a path to it; the test by its name as
//! libtest says it, as the run's jobs' logs name it -- a coverage stage's by
//! the run it keeps whole -- and where they name it in more than one
//! program, by the job whose log names it, `--job` (`affected/legacy`), and
//! by `--program`: the program's target as the runner recorded it from
//! cargo, `KIND/NAME` (`test/window`, `lib/atomos_files`), or its file,
//! which two builds of one target do not share. Its program's start is the
//! one the run kept (`programs/`).
//!
//! **The repeat line** (qualityconcept T3). Each test whose failure fails
//! a job of a run is followed, in the job's verdict and the run's summary,
//! by the one command that repeats it ([`Repeater::repeated`]): this
//! command ([`line()`], the one form a repetition is said in, by whatever
//! says it -- the first answer, [`crate::first_answer`], among them), its
//! run named by its path and its test, its job always and its
//! program where the job's log names the test in more than one -- proven,
//! as the verdict is written, by the lookup the command makes, to find the
//! very program that failed -- begun with what reaches the run's tree
//! from the shell that started the run, where the caller named that
//! ([`crate::inputs::REPEAT_VIA`]: a build VM's gate names the coordination's
//! `vm-run.sh --gate <host> <tree> --`). It repeats the test while the run's
//! build directory keeps the run and its program: a command asked of a run
//! that is gone, of a program removed or built again since -- the next
//! build of its target writes the same path -- says so and exits 2, never
//! running another build than the one that failed ([`as_it_ran`]); so does
//! one whose test it does not find, or finds in more than one program.
//!
//! `--condition ROW` runs it under a row of the flakes stage's conditions
//! ([`crate::flakes::conditions::ROWS`]) as the stage's round did -- its
//! thread count, zone, mask, network, temporary directory's file system,
//! soft limit of open files and its buses' delays, and what the
//! machine-bound list holds of its program as the rounds held it -- the
//! start the flakes stage kept of each program it failed a test of
//! apart from the runner's (`flakes-rerun/`) found as a job's, so
//! a run of that stage alone is rerun as well, through the driver's
//! own program, `cargo xtask __flakes enter` ([`crate::flakes::enter`]), and
//! `--seed SEED` the seed a failure said its row drew from, which the
//! buses' row needs: so the one rerun a failure of the rounds names
//! ([`crate::flakes::again`]) meets the test where it failed. The starved
//! row's windows need the job's delegated control group, which the stage
//! alone lays: that row is run again by the stage's own variables
//! (`ATOMOS_FLAKES_SEED`, `ATOMOS_FLAKES_ROWS`, [`crate::flakes`]).
//!
//! The word `replay` is the fuzz corpora's stage's ([`crate::replay`]):
//! one word, one sense.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use atomos_conformance::lists::identity::Target;
use atomos_conformance::quarantine::MENDED_AFTER;
use atomos_output::Output;
use atomos_syscall_process::supervision::Stop;
use serde::{Deserialize, Serialize};

use super::{REPETITION_WITHIN, starts, whole};
use crate::programs::bound::Network;
use crate::programs::recorded::Recorded;

/// The status of a test that could not be repeated as its run ran it: the
/// run gone or unread, the test not found, or found in more than one program
/// and none chosen, its start not kept, or its program gone or built again
/// since -- every [`Unfound`]: the tree's status of a task that passed in
/// part, something unmet (`atomos_task_grammar::grammar::PARTLY`).
pub const NOT_REPEATED: u8 = 2;

/// What `test --record` was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The run, by its directory's name or a path.
    pub run: String,
    /// The test's name.
    pub test: String,
    /// The job whose log names it, where named.
    pub job: Option<String>,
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

/// The run's directory `run` names, below `runs` where it is no path.
#[must_use]
pub fn directory(run: &str, runs: &Path) -> PathBuf {
    if run.contains('/') {
        PathBuf::from(run)
    } else {
        runs.join(run)
    }
}

/// Why a test cannot be repeated as its run ran it, each condition a
/// variant.
#[derive(Debug, thiserror::Error)]
pub enum Unfound {
    /// The run's directory is not there: removed with the build directory
    /// it lay in, or as one of the runs before the last
    /// [`crate::run::KEPT_RUNS`].
    #[error(
        "the run {} is gone: a build directory keeps its last {} runs, and none once it is \
         removed; its programs went with it, and its stage runs the test again",
        path.display(),
        crate::run::KEPT_RUNS
    )]
    Gone {
        /// The run's directory.
        path: PathBuf,
    },
    /// The run's directory does not read.
    #[error("{} cannot be read", path.display())]
    Record {
        /// The run's directory.
        path: PathBuf,
        /// Why.
        source: std::io::Error,
    },
    /// No test of the name in the record, or in the job or program chosen.
    #[error("the run's logs name no test {test}{}", chosen(job.as_deref(), program.as_deref()))]
    NoTest {
        /// The test's name.
        test: String,
        /// The job chosen.
        job: Option<String>,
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
        /// The programs, each by its target, or by its file where two
        /// share one.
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
    /// The program is gone from its build directory.
    #[error(
        "{} is gone: its build directory was cleaned since the run, and no command repeats the \
         run's own build",
        file.display()
    )]
    ProgramGone {
        /// The program's file.
        file: PathBuf,
    },
    /// The program, or a binary its tests start, built again since the run.
    #[error(
        "{} built again since the run, by a later build of the same targets: the run's own \
         build is gone, and repeating it would run another",
        built.join(" and ")
    )]
    Rebuilt {
        /// Each file built again.
        built: Vec<String>,
    },
}

/// A run's record as a command finds a test's program in it, read once:
/// each test the logs of its jobs name -- of one job alone where one is
/// chosen -- with the files of the programs that ran it ([`logs`]), and every
/// start the run kept (`programs/`); and, where a rerun under a row asks
/// it, what the flakes stage kept for its reruns
/// ([`crate::flakes::KEPT_FOR_RERUN`]): its failed rounds' logs beside the
/// jobs', and its starts, as the rounds made them, in place of the
/// runner's. No other reader of the run sees those.
#[derive(Debug, Clone)]
pub struct Lookup {
    /// The job chosen, where one is.
    job: Option<String>,
    /// Each test named, by its name: its programs' files, sorted, each once.
    ran: BTreeMap<String, Vec<String>>,
    /// Each start the run kept, by its program's file.
    starts: BTreeMap<String, Recorded>,
}

impl Lookup {
    /// The record of the run at `run`, in the repository at `root`: the logs
    /// of its jobs, `job`'s alone where one is chosen, and what the flakes
    /// stage kept in `kept`, where a rerun under a row reads it.
    ///
    /// # Errors
    ///
    /// Where the run's directory, or the one kept, is gone or does not read.
    pub fn of(
        run: &Path,
        root: &Path,
        (job, kept): (Option<&str>, Option<&Path>),
    ) -> Result<Self, Unfound> {
        let mut said = logs(run, root, job)?;
        let mut starts = starts(run);
        if let Some(kept) = kept.filter(|kept| kept.is_dir()) {
            said.extend(logs(kept, root, None)?);
            starts.extend(super::starts(kept));
        }
        let mut ran: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for said in said {
            let read = super::log::read(&said);
            // Each test by the program the log names it in, as the reader
            // gives every test one.
            let named = read.tests.iter().filter_map(|test| {
                read.programs
                    .get(test.program)
                    .map(|program| (test.name.clone(), program.path.clone()))
            });
            for (test, file) in named {
                ran.entry(test).or_default().push(file);
            }
        }
        for files in ran.values_mut() {
            files.sort();
            files.dedup();
        }
        Ok(Self {
            job: job.map(str::to_owned),
            ran,
            starts,
        })
    }

    /// The start of the program that ran `test`: the one the logs name it in,
    /// or `program` among them, by its target or its file, by the start the
    /// run kept.
    ///
    /// # Errors
    ///
    /// Where the logs name the test in no program, in more than one where
    /// none is chosen, or the run kept no start of its program.
    pub fn start(&self, test: &str, program: Option<&str>) -> Result<Recorded, Unfound> {
        // Each program by its target as the runner recorded it from cargo,
        // `<kind>/<name>`; by its file where the run kept no target of it.
        let named = |file: &str| {
            self.starts
                .get(file)
                .and_then(|start| start.target.as_ref())
                .map_or_else(|| file.to_owned(), ToString::to_string)
        };
        let mut chosen: Vec<(String, &String)> = self
            .ran
            .get(test)
            .into_iter()
            .flatten()
            .map(|file| (named(file), file))
            .filter(|(name, file)| {
                program.is_none_or(|program| program == name || program == file.as_str())
            })
            .collect();
        chosen.sort();
        let file = match chosen.as_slice() {
            [] => {
                return Err(Unfound::NoTest {
                    test: test.to_owned(),
                    job: self.job.clone(),
                    program: program.map(str::to_owned),
                });
            }
            [(_, file)] => *file,
            more => {
                // Two builds of one target are told apart by their files.
                let shared =
                    |name: &str| more.iter().filter(|(other, _)| other == name).count() > 1;
                return Err(Unfound::Programs {
                    test: test.to_owned(),
                    programs: more
                        .iter()
                        .map(|(name, file)| {
                            if shared(name) {
                                (*file).clone()
                            } else {
                                name.clone()
                            }
                        })
                        .collect(),
                });
            }
        };
        self.starts
            .get(file)
            .cloned()
            .ok_or_else(|| Unfound::NoStart {
                file: file.clone(),
                test: test.to_owned(),
            })
    }
}

/// Whether `start` still starts the build its run ran: its program there,
/// and neither it nor a binary its tests start built again since.
///
/// # Errors
///
/// [`Unfound::ProgramGone`], [`Unfound::Rebuilt`].
pub fn as_it_ran(start: &Recorded) -> Result<(), Unfound> {
    let file = start.file();
    if !file.exists() {
        return Err(Unfound::ProgramGone { file });
    }
    let mut built: Vec<String> = start
        .rebuilt()
        .then(|| file.display().to_string())
        .into_iter()
        .collect();
    built.extend(start.replaced().into_iter().map(str::to_owned));
    if built.is_empty() {
        Ok(())
    } else {
        Err(Unfound::Rebuilt { built })
    }
}

/// Each job's log of the run at `run`, whole, in the order of their names
/// -- `job`'s alone where one is chosen -- a coverage stage's as the run it
/// keeps whole below `root` ([`super::kept_whole`]).
///
/// # Errors
///
/// [`Unfound::Gone`]: the run's directory is not there;
/// [`Unfound::Record`]: it does not read.
pub fn logs(run: &Path, root: &Path, job: Option<&str>) -> Result<Vec<String>, Unfound> {
    let chosen = job.map(|job| crate::run::named(run, job, "log"));
    let mut paths: Vec<PathBuf> = std::fs::read_dir(run)
        .map_err(|source| {
            if source.kind() == std::io::ErrorKind::NotFound {
                Unfound::Gone {
                    path: run.to_owned(),
                }
            } else {
                Unfound::Record {
                    path: run.to_owned(),
                    source,
                }
            }
        })?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "log"))
        .filter(|path| chosen.as_ref().is_none_or(|chosen| chosen == path))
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

/// ` in <job>` and ` in <program>`, each where one is chosen.
fn chosen(job: Option<&str>, program: Option<&str>) -> String {
    [job, program]
        .into_iter()
        .flatten()
        .fold(String::new(), |mut said, chosen| {
            let _ = write!(said, " in {chosen}");
            said
        })
}

/// Why no command repeats a program its run never started
/// ([`super::Verdict::not_started`]): no run of it is there to repeat.
pub const NEVER_STARTED: &str = "its run never started it, so no run of it is there to repeat; \
                                  its job's stage runs it when it runs again";

/// How a test whose failure fails a job is repeated: the one command, or
/// why none does. What a reader of a red run reads of it, in the job's
/// verdict, beside the test's names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Repeat {
    /// The command that repeats it from the shell that started the run.
    Command(String),
    /// Why no command repeats it.
    Unrepeatable(String),
}

impl std::fmt::Display for Repeat {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Command(command) => write!(formatter, "repeated by {command}"),
            Self::Unrepeatable(why) => write!(formatter, "repeated by no command: {why}"),
        }
    }
}

/// Where a job's failed tests are repeated: its run, the repository it is
/// of, the job, and what reaches the run's tree from the shell that started
/// the run, where the caller named it ([`crate::inputs::REPEAT_VIA`]).
#[derive(Debug, Clone, Copy)]
pub struct Repeating<'a> {
    /// The run's directory.
    pub run: &'a Path,
    /// The repository's root.
    pub root: &'a Path,
    /// The job, by its id.
    pub job: &'a str,
    /// The command words a command in the run's tree begins with, from the
    /// shell that started the run; none where that shell is the tree's.
    pub via: Option<&'a str>,
}

/// How each failed test of a job is repeated: where ([`Repeating`]), and the
/// job's record read once ([`Lookup`]) -- or why it could not be.
#[derive(Debug)]
pub struct Repeater<'a> {
    /// Where.
    repeating: Repeating<'a>,
    /// The job's record, or why it could not be read: read at the first
    /// failed test that names one, so that a job without one -- every job
    /// that passed -- pays nothing for it.
    lookup: std::cell::OnceCell<Result<Lookup, String>>,
}

impl<'a> Repeater<'a> {
    /// The repeater of the job `repeating` names, its record not read yet.
    #[must_use]
    pub const fn new(repeating: Repeating<'a>) -> Self {
        Self {
            repeating,
            lookup: std::cell::OnceCell::new(),
        }
    }

    /// How the test `test` of the program whose file is `file` and whose
    /// target is `target`, a failure of the job, is repeated: the command, its
    /// program named only where the job's log names the test in more than
    /// one -- by its target, or its file where two builds of the target ran
    /// it -- each form proven as `test --record` would take it: to find the very
    /// program by the lookup the command makes ([`Lookup::start`]), and
    /// that program to be the run's own build still ([`as_it_ran`]); none
    /// for a program that failed naming no test, a record that could not be
    /// read, a start the lookup does not find, or a build gone or built
    /// again since -- a binary its tests start relinked by a later job of
    /// the run, say.
    #[must_use]
    pub fn repeated(&self, test: Option<&str>, file: &str, target: Option<&Target>) -> Repeat {
        let Some(test) = test else {
            return Repeat::Unrepeatable(
                "its program failed naming no test; its job's stage runs it again".to_owned(),
            );
        };
        let lookup = match self.lookup.get_or_init(|| {
            Lookup::of(
                self.repeating.run,
                self.repeating.root,
                (Some(self.repeating.job), None),
            )
            .map_err(|error| atomos_error::said(&error))
        }) {
            Ok(lookup) => lookup,
            Err(why) => return Repeat::Unrepeatable(why.clone()),
        };
        let mut why = format!("no lookup of the run finds {file}");
        for program in [None, target.map(ToString::to_string), Some(file.to_owned())] {
            match lookup.start(test, program.as_deref()) {
                Ok(start) if start.program == file => {
                    return match as_it_ran(&start) {
                        Ok(()) => Repeat::Command(line(&self.repeating, test, program.as_deref())),
                        Err(error) => Repeat::Unrepeatable(atomos_error::said(&error)),
                    };
                }
                Ok(_) | Err(Unfound::Programs { .. }) => {}
                Err(error) => {
                    why = atomos_error::said(&error);
                    break;
                }
            }
        }
        Repeat::Unrepeatable(why)
    }
}

/// The command that runs `test` of the job `repeating` names again, as
/// this task's usage says it, `--program` and its program where `program`
/// chooses one: the one form a red's repetition is said in, by whatever
/// says it (the first answer, [`crate::first_answer`], among them). The
/// run is named by its path, which finds it from any directory and
/// whatever build directory the shell names (`CARGO_TARGET_DIR`); each
/// word as a POSIX shell reads it back; begun with what reaches the run's
/// tree from the shell that started it, where the caller named that.
#[must_use]
pub fn line(repeating: &Repeating<'_>, test: &str, program: Option<&str>) -> String {
    let run = repeating.run.display().to_string();
    let mut words = vec![
        "cargo",
        "xtask",
        "test",
        "--record",
        &run,
        "--only",
        test,
        "--job",
        repeating.job,
    ];
    if let Some(program) = program {
        words.extend(["--program", program]);
    }
    let said = crate::hardware::remote::command(&words);
    match repeating.via {
        Some(via) => format!("{via} {said}"),
        None => said,
    }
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
    let own = condition.network && bound != Some(&crate::flakes::bound::Bound::Whole);
    let bus_delays = if condition.bus_delays {
        Some(seed.ok_or(Unconditioned::Unseeded { row })?.to_owned())
    } else {
        None
    };
    Ok((
        crate::flakes::enter::Conditions {
            group: None,
            umask: Some(condition.umask),
            network: if own { Network::Own } else { Network::Machine },
            ports: own.then_some(crate::flakes::conditions::OWN_PORTS),
            zone: Some(condition.zone.to_owned()),
            temporary: temporary.map(Path::to_path_buf),
            descriptors: condition.descriptors,
            bus_delays,
        },
        condition.threads,
    ))
}

/// `start` run whole under `conditions` by the driver's program `enter`
/// (`cargo xtask __flakes enter`), its thread count `threads` on a machine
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
    if conditions.network == Network::Own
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

/// `cargo xtask test --record`: the test `asked` names run again as it
/// asks, each outcome and the summary said on `output`; 0 where every run
/// passed, 1 where one failed, [`NOT_REPEATED`] where the test could not be
/// repeated as its run ran it.
pub fn run(asked: &Asked, output: &Output) -> ExitCode {
    // The mask and the limit of descriptors every program of a run starts
    // with.
    crate::process::fixed_mask();
    crate::process::fixed_descriptors();
    // The repository the run is of, whose build directory keeps its runs
    // and a coverage stage's whole run, from whichever of its directories
    // the command is asked.
    let here = std::env::current_dir().unwrap_or_default();
    let root = crate::repository::root(&here).unwrap_or(here);
    let run = directory(&asked.run, &crate::run_directory::runs(&root));
    // What the flakes stage kept for a rerun under one of its rows.
    let kept = asked
        .condition
        .map(|_| run.join(crate::flakes::KEPT_FOR_RERUN));
    let start = match Lookup::of(&run, &root, (asked.job.as_deref(), kept.as_deref()))
        .and_then(|lookup| lookup.start(&asked.test, asked.program.as_deref()))
        .and_then(|start| as_it_ran(&start).map(|()| start))
    {
        Ok(start) => start,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return ExitCode::from(NOT_REPEATED);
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
    let stop = Arc::new(Stop::new());
    let mut outcomes = Vec::new();
    // The row's temporary directory, made once, removed at the end.
    let mut made = None;
    for time in 1..=asked.times {
        let program = match program_of(asked, (&start, &bound), &profiles, &mut made) {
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
    use std::fmt::Write as _;
    use std::path::{Path, PathBuf};

    use atomos_conformance::lists::identity::Target;
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{
        Asked, Lookup, NOT_REPEATED, Recorded, Repeat, Repeater, Repeating, Unconditioned, Unfound,
        as_it_ran, clean_in_a_row, conditions_of, directory, entered, left_out, line, summary,
    };
    use crate::programs::bound::Network;

    /// The start of `test`, `program` chosen, in the run at `run` of the
    /// repository at `root`, its jobs' logs read -- `job`'s alone where one
    /// is chosen -- as the command reads them.
    fn start_of(
        run: &Path,
        root: &Path,
        (job, test): (Option<&str>, &str),
        program: Option<&str>,
    ) -> Result<Recorded, Unfound> {
        Lookup::of(run, root, (job, None))?.start(test, program)
    }

    /// How the failed `test` of the program `file` of `target`, a failure
    /// of the job `repeating` names, is repeated.
    fn repeated(
        repeating: &Repeating<'_>,
        test: Option<&str>,
        file: &str,
        target: Option<&Target>,
    ) -> Repeat {
        Repeater::new(*repeating).repeated(test, file, target)
    }

    /// What the words of `cargo xtask` `words` ask of `test --record`, read
    /// by the driver's tree as a person's command line is.
    fn read(words: &[&str]) -> Asked {
        use crate::task::grammar::{
            CONDITION, JOB_FLAG, ONLY, PROGRAM, PROGRAM_FLAG, RECORD, SEED, TIMES,
        };
        let words: Vec<std::ffi::OsString> = words.iter().map(Into::into).collect();
        match atomos_arguments::read(&PROGRAM, &words, &atomos_arguments::Environment::default()) {
            Ok(atomos_arguments::Asked::Run(invocation)) => {
                let times: std::num::NonZeroU32 =
                    crate::task::required(&invocation, &TIMES).expect("its default");
                Asked {
                    run: crate::task::required(&invocation, &RECORD).expect("the run"),
                    test: crate::task::required(&invocation, &ONLY).expect("the test"),
                    job: crate::task::optional(&invocation, &JOB_FLAG).expect("read"),
                    program: crate::task::optional(&invocation, &PROGRAM_FLAG).expect("read"),
                    times: times.get(),
                    condition: crate::task::optional(&invocation, &CONDITION)
                        .expect("read")
                        .map(std::num::NonZeroUsize::get),
                    seed: crate::task::optional(&invocation, &SEED).expect("read"),
                }
            }
            other => panic!("{words:?}: {other:?}"),
        }
    }

    /// The command `words` asked as the workspace's task is, through its
    /// one entry, the words after `cargo xtask`: its exit status.
    fn task(words: &[&str]) -> String {
        let (output, _kept) = atomos_output::Output::kept(false);
        format!(
            "{:?}",
            crate::task::dispatch(
                ["xtask"].iter().chain(words).map(Into::into).collect(),
                &output
            )
        )
    }

    /// The exit status `code`, as [`task`] says one.
    fn exit(code: u8) -> String {
        format!("{:?}", std::process::ExitCode::from(code))
    }

    /// Verifies: REQ-CI-605, REQ-CI-6134. Technique: equivalence
    /// partitioning of the command line -- the run and test alone, every
    /// option, and `--job` or `--program` without a run. Oracle: the tree
    /// (`test`'s flags and relations) and the status of the tree's
    /// refusals.
    #[test]
    fn the_command_line_reads_as_the_tree_declares_it() {
        assert_eq!(
            read(&["test", "--record", "r1", "--only", "a::b"]),
            Asked {
                run: "r1".to_owned(),
                test: "a::b".to_owned(),
                job: None,
                program: None,
                times: 1,
                condition: None,
                seed: None,
            }
        );
        assert_eq!(
            read(&[
                "test",
                "--times",
                "300",
                "--record",
                "r1",
                "--program",
                "test/window",
                "--only",
                "a::b",
                "--job",
                "affected/legacy"
            ]),
            Asked {
                run: "r1".to_owned(),
                test: "a::b".to_owned(),
                job: Some("affected/legacy".to_owned()),
                program: Some("test/window".to_owned()),
                times: 300,
                condition: None,
                seed: None,
            }
        );
        for alone in [["--job", "affected/legacy"], ["--program", "test/window"]] {
            assert_eq!(
                task(&[&["test"][..], &alone[..]].concat()),
                exit(crate::task::USAGE)
            );
        }
        assert_eq!(
            NOT_REPEATED,
            atomos_task_grammar::grammar::PARTLY.status,
            "the tree's status of a task that passed in part"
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

    /// Verifies: REQ-CI-6128, REQ-CI-6133. Technique: equivalence
    /// partitioning -- a test its run's logs name in one program, one a
    /// program chooses, a run's path a shell would split, and a run reached
    /// through another machine's shell. Oracle: the usage, whose reader
    /// takes each line back as asked, and a POSIX shell's quoting.
    #[test]
    fn a_repetition_is_said_in_the_usage_s_form() {
        let repeating = Repeating {
            run: Path::new("/t/ci/1-2"),
            root: Path::new("/t"),
            job: "affected/legacy",
            via: None,
        };
        let said = line(&repeating, "a::b", None);
        assert_eq!(
            said,
            "cargo xtask test --record /t/ci/1-2 --only a::b --job affected/legacy"
        );
        let chosen = line(&repeating, "a::b", Some("test/window"));
        assert_eq!(
            chosen,
            "cargo xtask test --record /t/ci/1-2 --only a::b --job affected/legacy --program test/window"
        );
        for (said, program) in [(said, None), (chosen, Some("test/window".to_owned()))] {
            let words: Vec<&str> = said.split(' ').skip(2).collect();
            assert_eq!(
                read(&words),
                Asked {
                    run: "/t/ci/1-2".to_owned(),
                    test: "a::b".to_owned(),
                    job: Some("affected/legacy".to_owned()),
                    program,
                    times: 1,
                    condition: None,
                    seed: None,
                }
            );
        }
        let spaced = Repeating {
            run: Path::new("/t/a run/ci/1-2"),
            via: Some("vm-run.sh --gate atomos-build5 /t --"),
            ..repeating
        };
        assert_eq!(
            line(&spaced, "a::b", None),
            "vm-run.sh --gate atomos-build5 /t -- cargo xtask test --record '/t/a run/ci/1-2' \
             --only a::b --job affected/legacy"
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
                network: Network::Machine,
                ports: None,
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
        assert_eq!(network.network, Network::Own);
        assert_eq!(network.ports, Some(crate::flakes::conditions::OWN_PORTS));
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
            program_built: None,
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
            "/x/atomos-xtask __flakes enter --umask 002 --zone Pacific/Kiritimati -- /w/window-01 --nocapture --test-threads=1"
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
        assert_eq!((kept.network, kept.ports), (Network::Machine, None));
        let tests = Bound::Tests(vec!["binds".to_owned()]);
        let (own, _) = conditions_of(6, None, None, Some(&tests)).expect("met");
        assert_eq!(
            (own.network, own.ports),
            (Network::Own, Some(crate::flakes::conditions::OWN_PORTS))
        );
        let start = Recorded {
            program: "/w/net-01".to_owned(),
            arguments: vec!["--nocapture".to_owned()],
            directory: "/w".to_owned(),
            environment: std::collections::BTreeMap::new(),
            built: std::collections::BTreeMap::new(),
            program_built: None,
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

    /// Verifies: REQ-CI-605, REQ-CI-6134. Technique: scenario over a run's
    /// directory --
    /// the test in one program, in two, in none, chosen by its program's
    /// target or its file, by its job, in a coverage stage's run kept
    /// whole, two builds of one target told apart by their files, a program
    /// whose start was not kept, and a run that is gone. Oracle: the run as
    /// the driver leaves it (each job's log, `programs/*.recorded`) and
    /// libtest's lines in a log.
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
            "     Running /w/window-01\ntest kept ... ok\n     Running /c/window-04\ntest opens ... ok\n",
        )
        .expect("written");
        let start_of =
            |run: &Path, job, test: &str, program| start_of(run, root.path(), (job, test), program);
        std::fs::create_dir(run.path().join("programs")).expect("made");
        std::fs::write(
            run.path().join("programs/1-a-0.recorded"),
            "{\"program\":\"/w/window-01\",\"arguments\":[],\"directory\":\"/w\",\"environment\":{},\
             \"target\":\"test/window\"}\n\
             {\"program\":\"/w/other-02\",\"arguments\":[],\"directory\":\"/w\",\"environment\":{},\
             \"target\":\"lib/other\"}\n\
             {\"program\":\"/c/window-04\",\"arguments\":[],\"directory\":\"/c\",\"environment\":{},\
             \"target\":\"test/window\"}\n",
        )
        .expect("written");
        let found = start_of(run.path(), Some("affected/legacy"), "opens", None).expect("found");
        assert_eq!(found.program, "/w/window-01");
        let kept = start_of(run.path(), None, "kept", None).expect("found");
        assert_eq!(kept.program, "/w/window-01");
        let said =
            atomos_error::said(&start_of(run.path(), None, "both", None).expect_err("ambiguous"));
        assert!(said.contains("in 2 programs"), "{said}");
        assert!(said.contains("lib/other, test/window"), "{said}");
        // A program is chosen by the target the runner recorded of it, or
        // by its file -- never by a stem of its file's name.
        assert_eq!(
            start_of(run.path(), None, "both", Some("lib/other"))
                .expect("chosen")
                .program,
            "/w/other-02"
        );
        assert_eq!(
            start_of(run.path(), None, "both", Some("/w/other-02"))
                .expect("chosen")
                .program,
            "/w/other-02"
        );
        let said = atomos_error::said(
            &start_of(run.path(), None, "both", Some("other")).expect_err("a stem"),
        );
        assert!(said.contains("name no test both in other"), "{said}");
        // Two builds of one target, in two jobs: told apart by their
        // files, or by the job.
        let said = atomos_error::said(
            &start_of(run.path(), None, "opens", Some("test/window")).expect_err("two builds"),
        );
        assert!(said.contains("in 2 programs"), "{said}");
        assert!(said.contains("/c/window-04, /w/window-01"), "{said}");
        assert_eq!(
            start_of(run.path(), Some("coverage/legacy"), "opens", None)
                .expect("chosen")
                .program,
            "/c/window-04"
        );
        let said = atomos_error::said(
            &start_of(
                run.path(),
                Some("coverage/legacy"),
                "lost",
                Some("test/window"),
            )
            .expect_err("none in the job"),
        );
        assert!(
            said.contains("name no test lost in coverage/legacy in test/window"),
            "{said}"
        );
        // A program the run kept no start of is named by its file.
        let said = atomos_error::said(
            &start_of(run.path(), None, "lost", Some("/w/gone-03")).expect_err("not kept"),
        );
        assert!(said.contains("kept no start of /w/gone-03"), "{said}");
        // A run that is gone says so, and what goes with it.
        let said = atomos_error::said(
            &start_of(&run.path().join("absent"), None, "x", None).expect_err("no record"),
        );
        assert!(said.contains("absent is gone"), "{said}");
        assert!(said.contains("keeps its last 50 runs"), "{said}");
        // A run's directory that is no directory does not read.
        let said = atomos_error::said(
            &start_of(&run.path().join("programs/1-a-0.recorded"), None, "x", None)
                .expect_err("no directory"),
        );
        assert!(said.contains("cannot be read"), "{said}");
    }

    /// A failing test program of the test's own: it lists `closes` and
    /// `opens` as libtest does, passes `opens` and fails `closes` every
    /// time.
    const FAILS: &str = "#!/bin/bash\n\
        if [ \"$1\" = --list ]; then printf '%s\\n' 'closes: test' 'opens: test'; exit 0; fi\n\
        printf '%s\\n' 'test opens ... ok' 'test closes ... FAILED'\nexit 101\n";

    /// A run's directory in `directory`, as the driver leaves it, whose job
    /// `affected/legacy` ran each of `programs` -- its file's name, its
    /// target -- which each failed `closes`, made by [`FAILS`], and whose
    /// job `coverage/legacy` ran the first's build of another file:
    /// recorded as the runner records them.
    fn failed_run(directory: &Path, programs: &[(&str, &str)]) -> (PathBuf, Vec<PathBuf>) {
        let run = directory.join("ci/1767000000-4242");
        std::fs::create_dir_all(run.join("programs")).expect("made");
        let mut log = String::new();
        let mut recorded = String::new();
        let mut files = Vec::new();
        for (name, target) in programs {
            let file = directory.join(name);
            atomos_testkit::executable::write(&file, FAILS, 0o755);
            let _ = write!(
                log,
                "     Running {}\ntest opens ... ok\ntest closes ... FAILED\n",
                file.display()
            );
            let mut start = crate::programs::recorded::Recorded::new(
                file.display().to_string(),
                Vec::new(),
                directory.display().to_string(),
                std::collections::BTreeMap::new(),
            );
            start.target = Target::of(target);
            recorded.push_str(&start.line());
            files.push(file);
        }
        std::fs::write(run.join("affected-legacy.log"), log).expect("written");
        std::fs::write(run.join("programs/1-a-0.recorded"), recorded).expect("written");
        (run, files)
    }

    /// Verifies: REQ-CI-6133. Technique: scenario through the verdict's two
    /// failed tests of one name in two programs, then one in a program of
    /// its own, a program that failed naming no test and one whose start
    /// the run did not keep; with and without what reaches the run's tree.
    /// Oracle: the repeat line (qualityconcept T3) -- each command names
    /// its job, and its program where the job's log names the test in more
    /// than one, and finds that very program by the command's own lookup.
    #[test]
    fn each_failed_test_is_repeated_by_one_command_that_finds_its_program() {
        let directory = tempfile::tempdir().expect("a directory");
        let (run, files) = failed_run(
            directory.path(),
            &[("window-01", "test/window"), ("other-02", "lib/other")],
        );
        let root = directory.path().join("repository");
        let repeating = Repeating {
            run: &run,
            root: &root,
            job: "affected/legacy",
            via: None,
        };
        let path = run.display().to_string();
        let each: Vec<Repeat> = [("test/window", &files[0]), ("lib/other", &files[1])]
            .iter()
            .map(|(target, file)| {
                repeated(
                    &repeating,
                    Some("closes"),
                    &file.display().to_string(),
                    Target::of(target).as_ref(),
                )
            })
            .collect();
        assert_eq!(
            each,
            [
                Repeat::Command(format!(
                    "cargo xtask test --record {path} --only closes --job affected/legacy --program test/window"
                )),
                Repeat::Command(format!(
                    "cargo xtask test --record {path} --only closes --job affected/legacy --program lib/other"
                ))
            ]
        );
        // Two builds of one target that both failed the test in one job:
        // each by its file.
        let twice = directory.path().join("twice");
        let (twice_run, twice_files) = failed_run(
            &twice,
            &[("window-01", "test/window"), ("window-02", "test/window")],
        );
        let second = twice_files[1].display().to_string();
        assert_eq!(
            repeated(
                &Repeating {
                    run: &twice_run,
                    root: &root,
                    job: "affected/legacy",
                    via: None,
                },
                Some("closes"),
                &second,
                Target::of("test/window").as_ref()
            ),
            Repeat::Command(format!(
                "cargo xtask test --record {} --only closes --job affected/legacy --program {second}",
                twice_run.display()
            ))
        );
    }

    /// Verifies: REQ-CI-6133. Technique: scenario -- a test its job names in
    /// one program alone, with and without what reaches the run's tree; a
    /// program that failed naming no test; one whose start the run did not
    /// keep. Oracle: the repeat line -- no program named where none is
    /// needed, the run by its path, the caller's words first, and why no
    /// command repeats the last two.
    #[test]
    fn a_lone_test_is_repeated_without_its_program_and_an_unnamed_failure_by_none() {
        let directory = tempfile::tempdir().expect("a directory");
        let (run, files) = failed_run(directory.path(), &[("window-01", "test/window")]);
        let root = directory.path().join("repository");
        let file = files[0].display().to_string();
        let mut lone_repeating = Repeating {
            run: &run,
            root: &root,
            job: "affected/legacy",
            via: Some("vm-run.sh --gate atomos-build5 /t/atomos-lane --"),
        };
        assert_eq!(
            repeated(
                &lone_repeating,
                Some("closes"),
                &file,
                Target::of("test/window").as_ref()
            ),
            Repeat::Command(format!(
                "vm-run.sh --gate atomos-build5 /t/atomos-lane -- cargo xtask test --record {} \
                 --only closes --job affected/legacy",
                run.display()
            ))
        );
        lone_repeating.via = None;
        // A program that named no test, and one the run kept no start of.
        assert_eq!(
            repeated(&lone_repeating, None, &file, None),
            Repeat::Unrepeatable(
                "its program failed naming no test; its job's stage runs it again".to_owned()
            )
        );
        std::fs::remove_dir_all(run.join("programs")).expect("removed");
        let why = format!("the run kept no start of {file}, which ran closes");
        assert_eq!(
            repeated(
                &lone_repeating,
                Some("closes"),
                &file,
                Target::of("test/window").as_ref(),
            ),
            Repeat::Unrepeatable(why.clone())
        );
        assert_eq!(
            Repeat::Unrepeatable(why.clone()).to_string(),
            format!("repeated by no command: {why}")
        );
        assert_eq!(
            Repeat::Command("cargo xtask test --record r --only t".to_owned()).to_string(),
            "repeated by cargo xtask test --record r --only t"
        );
    }

    /// Verifies: REQ-CI-6133. Technique: scenario -- a repeater over a
    /// job's record asked of a program that named no test, then of a test
    /// whose program is the run's build, then of the same test after a
    /// binary its tests start was relinked, and after its program was built
    /// again at its path. Oracle: review of repeatline, findings 1 and 2 --
    /// the record is read only once a failure names a test, and a command is
    /// printed only for a build `test --record` would still run, never one it would
    /// refuse with 2.
    #[test]
    fn a_command_is_printed_only_for_the_run_s_own_build_and_the_record_read_only_for_one() {
        let directory = tempfile::tempdir().expect("a directory");
        let (run, files) = failed_run(directory.path(), &[("window-01", "test/window")]);
        let root = directory.path().join("repository");
        let file = files[0].display().to_string();
        // A binary the program's tests start, as cargo hands it them.
        let tool = directory.path().join("atomos-tool");
        atomos_testkit::executable::write(&tool, "#!/bin/bash\nexit 0\n", 0o755);
        let mut start = Recorded::new(
            file.clone(),
            Vec::new(),
            directory.path().display().to_string(),
            std::iter::once((
                "CARGO_BIN_EXE_atomos-tool".to_owned(),
                tool.display().to_string(),
            ))
            .collect(),
        );
        start.target = Target::of("test/window");
        std::fs::write(run.join("programs/1-a-0.recorded"), start.line()).expect("written");
        let repeating = Repeating {
            run: &run,
            root: &root,
            job: "affected/legacy",
            via: None,
        };
        let asked = |repeater: &Repeater<'_>| {
            repeater.repeated(Some("closes"), &file, Target::of("test/window").as_ref())
        };
        let repeater = Repeater::new(repeating);
        assert!(repeater.lookup.get().is_none());
        assert_eq!(
            repeater.repeated(None, &file, None),
            Repeat::Unrepeatable(
                "its program failed naming no test; its job's stage runs it again".to_owned()
            )
        );
        assert!(repeater.lookup.get().is_none(), "read for no named test");
        assert_eq!(
            asked(&repeater),
            Repeat::Command(format!(
                "cargo xtask test --record {} --only closes --job affected/legacy",
                run.display()
            ))
        );
        assert!(repeater.lookup.get().is_some());
        // The binary relinked by a later job of the run: no command.
        let relinked = directory.path().join("atomos-tool.next");
        atomos_testkit::executable::write(&relinked, "#!/bin/bash\nexit 0\n", 0o755);
        moved(Name::path(&relinked), Name::path(&tool), Existing::Replaced).expect("replaced");
        let built_again = |what: &str| {
            Repeat::Unrepeatable(format!(
                "{what} built again since the run, by a later build of the same targets: the \
                 run's own build is gone, and repeating it would run another"
            ))
        };
        assert_eq!(
            asked(&Repeater::new(repeating)),
            built_again(&tool.display().to_string())
        );
        // The program itself built again at its path: none either.
        let next = directory.path().join("window-01.next");
        atomos_testkit::executable::write(&next, FAILS, 0o755);
        moved(Name::path(&next), Name::path(&files[0]), Existing::Replaced).expect("replaced");
        assert_eq!(
            asked(&Repeater::new(repeating)),
            built_again(&format!("{file} and {}", tool.display()))
        );
    }

    /// Verifies: REQ-CI-6133, REQ-CI-6134. Technique: scenario through the
    /// task -- the command a verdict printed, run as printed against the run's
    /// directory, then the same run after its program was built again,
    /// after its program was removed, and after the run itself was.
    /// Oracle: the repeat line -- the command reproduces the failure (1),
    /// and a command printed for a build or a run that is gone says so and
    /// exits 2, never running another build.
    #[test]
    fn the_printed_command_repeats_the_failure_until_its_build_is_gone() {
        let directory = tempfile::tempdir().expect("a directory");
        let (run, files) = failed_run(directory.path(), &[("window-01", "test/window")]);
        let root = directory.path().join("repository");
        let file = files[0].display().to_string();
        let command = format!(
            "cargo xtask test --record {} --only closes --job affected/legacy",
            run.display()
        );
        assert_eq!(
            repeated(
                &Repeating {
                    run: &run,
                    root: &root,
                    job: "affected/legacy",
                    via: None,
                },
                Some("closes"),
                &file,
                Target::of("test/window").as_ref(),
            ),
            Repeat::Command(command.clone())
        );
        let printed: Vec<&str> = command
            .strip_prefix("cargo xtask ")
            .expect("the task")
            .split(' ')
            .collect();
        assert_eq!(task(&printed), exit(1), "{command}");
        assert_eq!(
            task(&[printed.as_slice(), &["--times", "2"]].concat()),
            exit(1)
        );
        let start =
            start_of(&run, &root, (Some("affected/legacy"), "closes"), None).expect("found");
        assert!(as_it_ran(&start).is_ok());
        // Built again by a later build: the same path, another file.
        let next = directory.path().join("window-01.next");
        atomos_testkit::executable::write(&next, FAILS, 0o755);
        moved(Name::path(&next), Name::path(&files[0]), Existing::Replaced).expect("replaced");
        assert_eq!(task(&printed), exit(2));
        let said = atomos_error::said(&as_it_ran(&start).expect_err("rebuilt"));
        assert!(said.contains("built again since the run"), "{said}");
        assert!(said.starts_with(&file), "{said}");
        // A binary its tests start built again: the run's build is gone too.
        let mut started = start.clone();
        started.program_built = None;
        started
            .built
            .insert(file.clone(), "0:0:0.000000000".to_owned());
        assert!(
            matches!(as_it_ran(&started), Err(Unfound::Rebuilt { built }) if built == [file.clone()])
        );
        std::fs::remove_file(&files[0]).expect("removed");
        assert_eq!(task(&printed), exit(2));
        let said = atomos_error::said(&as_it_ran(&start).expect_err("removed"));
        assert!(said.contains("is gone"), "{said}");
        std::fs::remove_dir_all(&run).expect("removed");
        assert_eq!(task(&printed), exit(2));
    }

    /// Verifies: REQ-CI-605, REQ-CI-6134. Technique: scenario through the
    /// task's whole
    /// path -- a test passing twice in its program run whole while a
    /// sibling fails beside it, a program that fails and is said, a
    /// program that is gone, a test the run's logs do not name, and a
    /// command line that does not read.
    /// Oracle: the command's exit codes, 0 every run passed, 1 one failed, 2
    /// the test could not be repeated, 3 a usage error.
    #[test]
    fn the_task_runs_a_recorded_test_again_and_says_how_it_came_out() {
        let run = tempfile::tempdir().expect("a directory");
        let passes = run.path().join("passes-01");
        let gone = run.path().join("gone-04");
        // A file no one may execute: a program that cannot be started.
        let unstarted = run.path().join("unstarted-05");
        std::fs::write(&unstarted, "test unstarted\n").expect("written");
        atomos_testkit::executable::write(
            &passes,
            "#!/bin/bash\necho 'test opens ... ok'\necho 'test beside ... FAILED'\nexit 101\n",
            0o755,
        );
        std::fs::write(
            run.path().join("affected-legacy.log"),
            format!(
                "     Running {}\ntest opens ... ok\n     Running /usr/bin/false\ntest closes ... ok\n     \
                 Running {}\ntest lost ... ok\n     Running {}\ntest unstarted ... ok\n",
                passes.display(),
                gone.display(),
                unstarted.display()
            ),
        )
        .expect("written");
        std::fs::create_dir(run.path().join("programs")).expect("made");
        std::fs::write(
            run.path().join("programs/1-a-0.recorded"),
            format!(
                "{{\"program\":\"{}\",\"arguments\":[],\"directory\":\"/\",\"environment\":{{}}}}\n\
                 {{\"program\":\"/usr/bin/false\",\"arguments\":[],\"directory\":\"/\",\"environment\":{{}}}}\n\
                 {{\"program\":\"{}\",\"arguments\":[],\"directory\":\"/\",\"environment\":{{}}}}\n\
                 {{\"program\":\"{}\",\"arguments\":[],\"directory\":\"/\",\"environment\":{{}}}}\n",
                passes.display(),
                gone.display(),
                unstarted.display()
            ),
        )
        .expect("written");
        let path = run.path().display().to_string();
        // Its program run whole, a sibling failing beside it: the named
        // test's own line says it passed.
        let again = |test: &str| ["test", "--record", &path, "--only", test].map(str::to_owned);
        let asked = |words: &[String]| task(&words.iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(
            asked(&[&again("opens")[..], &["--times".to_owned(), "2".to_owned()]].concat()),
            exit(0)
        );
        assert_eq!(asked(&again("closes")), exit(1));
        // A program that is gone is not run; one that cannot be started
        // fails each run.
        assert_eq!(asked(&again("lost")), exit(2));
        assert_eq!(asked(&again("unstarted")), exit(1));
        assert_eq!(asked(&again("nothing")), exit(2));
        // Without its test: refused by the tree.
        assert_eq!(task(&["test", "--record", &path]), exit(3));
    }
}

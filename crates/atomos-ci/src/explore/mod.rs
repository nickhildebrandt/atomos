// SPDX-License-Identifier: Apache-2.0

//! Exploration as a standing job (roadmap M0.25; `docs/ci.md`,
//! "Exploration"): `cargo xtask exploration run` runs one generator of the
//! registry over ground no test asks about -- valid configurations drawn
//! at random first, clocks, disks and a cut update after them -- each run
//! from a seed of its own, said first and recorded, each run saying which
//! of its generator's rare states it reached. The commands are declared in
//! the tree (`atomos_task_grammar::exploration`) and run here:
//!
//! - `cargo xtask exploration list` -- the registry: each generator, the
//!   part of atomos and the kind of trouble it explores, and the test
//!   program that is it;
//! - `cargo xtask exploration run <generator> [--seed <seed>] [--budget
//!   <seconds>] [--into <directory>]` -- the generator run: its seed drawn
//!   from the kernel unless one is given, said before anything runs; its
//!   program (`cargo test --locked -p <package> --test <target>`) run from
//!   the checkout's root with the seed, the budget and the report's file
//!   handed to it (`atomos_test_world::exploration`); its output and its
//!   report kept in the record's directory (`target/exploration` of the
//!   checkout where none is named) as its evidence; and the run appended
//!   to the record's `exploration.tsv` ([`record`]). 0 it explored, 4
//!   ([`crate::continuous::FOUND`]) it found something or reached no rare
//!   state -- said as an error, with the seed and the command that
//!   replays it --, 1 it could not be run or wrote no report, 3 a usage
//!   error;
//! - `cargo xtask __exploration run <results> [--budget <seconds>]` -- the
//!   job's step: the generator whose turn it is by the record
//!   ([`record::turn`]) run so, with a fresh seed and, unless one is
//!   given, its registered budget; its exits are the run's;
//! - `cargo xtask exploration show [<file>]` -- the exploration map, as the
//!   record holds it ([`record::map`]): the newest run of each generator,
//!   with the part and the kind of trouble it said.
//!
//! A generator is a test program of the crate that links what it drives
//! (`atomos_testkit::exploration`), so that the driver links none of the
//! product. Its part, kind and method are said here, once; the program
//! says its name in its report, and a report of another generator, or of
//! another seed, is refused.

pub mod record;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_arguments::Invocation;
use atomos_output::Output;
use atomos_task_grammar::exploration::{BUDGET, LIST, RUN, SHOW};
use atomos_test_world::exploration::{BUDGET_VARIABLE, REPORT_VARIABLE, Report, SEED_VARIABLE};

use self::record::Run;
use crate::continuous::tables::Second;
use crate::continuous::{FOUND, appended};
use crate::process::Program;
use crate::task::{Misread, grammar, operand, operands, optional, path_of};

/// A generator of the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Registered {
    /// Its name, as the command is given it and its program reports it.
    pub name: &'static str,
    /// The package whose test program it is.
    pub package: &'static str,
    /// The test program.
    pub target: &'static str,
    /// The part of atomos it explores: the exploration map's first column.
    pub part: &'static str,
    /// The kind of trouble it looks for there: the map's second.
    pub kind: &'static str,
    /// How it looks: the map's method.
    pub method: &'static str,
    /// How long the job's turn runs it.
    pub budget: Duration,
}

/// Every generator, in the order the job takes its turns.
pub const GENERATORS: &[Registered] = &[
    Registered {
        name: "projects",
        package: "atomos-cli",
        target: "explore_projects",
        part: "project configuration (validate and its plan)",
        kind: "strange but valid configurations drawn at random",
        method: "cargo xtask exploration run projects: one machine's project drawn, its seed of levels \
             from the pairwise variants' table and what the table writes at one value drawn \
             across what validate states of it, made ready as atomos test is handed one and \
             validated with its plan -- the plan alone, no claim held; and each protective \
             rule of validate the drawer breaks broken in a part of its domain drawn, refused \
             at the line that breaks it",
        // Measured on a gate machine of the idle class, where the job runs
        // (atomos-build11, 2026-12-31): 62 draws in a budget of 300 s,
        // about 370 a turn; the gate's four in 10.5 s.
        budget: Duration::from_mins(30),
    },
    Registered {
        name: "writers",
        package: "atomos-cli",
        target: "explore_writers",
        part: "CLI shared state: the project's vault",
        kind: "two writers at once (lost update, torn pair)",
        method: "cargo xtask exploration run writers: a number of processes drawn, each a drawn sequence of \
             `atomos vault set` of a name of its own and reads of the vault's names, all at once \
             on one vault, their history recorded and held to real time -- every set \
             acknowledged is in every read begun after it -- and to one count each -- no two \
             acknowledged sets report the same number of entries (assurance-r15)",
        // Measured on a gate machine of the idle class, where the job runs
        // (atomos-build11, 2026-12-31): 24 draws in a budget of 300 s,
        // about 140 a turn; the gate's one in 15.5 s. With
        // the vault's lock broken (a lock file a process) three runs of
        // three found within two draws: a lost acknowledged set, or a set
        // that failed.
        budget: Duration::from_mins(30),
    },
];

/// The generator named `name`.
#[must_use]
pub fn registered(name: &str) -> Option<&'static Registered> {
    GENERATORS.iter().find(|generator| generator.name == name)
}

/// How long a generator's program may take beyond its budget: its build,
/// the workspace's test profile from cold, and its last draw.
const BUILD: Duration = Duration::from_secs(3600);

/// The record's file in its directory.
pub const RECORD: &str = "exploration.tsv";

/// What `cargo xtask exploration` or `__exploration` is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// The registry said.
    List,
    /// A generator run.
    Run(Asked),
    /// The job's step: the generator whose turn it is, run.
    Turn {
        /// The record's directory.
        record: PathBuf,
        /// The budget, where one is given.
        budget: Option<u64>,
    },
    /// The exploration map said, from the record named, or else the
    /// checkout's own.
    Map(Option<PathBuf>),
}

/// A run asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The generator.
    pub generator: &'static Registered,
    /// The seed, where one is given.
    pub seed: Option<u64>,
    /// The budget in seconds, where one is given.
    pub budget: Option<u64>,
    /// The record's directory, where one is given.
    pub record: Option<PathBuf>,
}

/// A command line of the exploration's the tree takes and the registry
/// does not.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// A generator the registry does not hold.
    #[error("{0:?} is no generator of the registry: `cargo xtask exploration list` names them")]
    Generator(String),
    /// A seed out of its form.
    #[error("{0:?} is no seed: a whole number below 2^64")]
    Seed(String),
}

/// A seed, read.
fn seed_of(text: &str) -> Result<u64, Misused> {
    text.parse()
        .ok()
        .filter(|_| text.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or_else(|| Misused::Seed(text.to_owned()))
}

/// What `invocation`, a command of `exploration` or `__exploration`, asks;
/// or what the registry refuses of it.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub fn asked(invocation: &Invocation) -> Result<Result<Command, Misused>, Misread> {
    let command = invocation.command();
    if std::ptr::eq(command, &raw const LIST) {
        return Ok(Ok(Command::List));
    }
    if std::ptr::eq(command, &raw const SHOW) {
        let file = operands::<PathBuf>(invocation, 0)?.into_iter().next();
        return Ok(Ok(Command::Map(file)));
    }
    let budget = optional::<u64>(invocation, &BUDGET)?;
    if !std::ptr::eq(command, &raw const RUN) {
        return Ok(Ok(Command::Turn {
            record: operand(invocation, 0)?,
            budget,
        }));
    }
    let name: String = operand(invocation, 0)?;
    let Some(generator) = registered(&name) else {
        return Ok(Err(Misused::Generator(name)));
    };
    let seed = match optional::<String>(invocation, &grammar::SEED)? {
        Some(text) => match seed_of(&text) {
            Ok(seed) => Some(seed),
            Err(misused) => return Ok(Err(misused)),
        },
        None => None,
    };
    Ok(Ok(Command::Run(Asked {
        generator,
        seed,
        budget,
        record: optional::<PathBuf>(invocation, &grammar::INTO)?,
    })))
}

/// Why a command of the exploration's failed.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// The current directory could not be read.
    #[error("the current directory could not be read")]
    Here(#[source] std::io::Error),
    /// The current directory is in no checkout.
    #[error("the current directory is in no checkout")]
    Checkout(#[source] crate::repository::Error),
    /// Git could not say the revision the run is of.
    #[error("git could not say the revision of HEAD")]
    Revision(#[source] crate::repository::Error),
    /// The kernel gave no seed.
    #[error("the kernel's randomness gave no seed")]
    Seed(#[source] atomos_syscall_process::Errno),
    /// A file of the run's or of the record could not be read or written.
    #[error("{} could not be read or written", path.display())]
    File {
        /// It.
        path: PathBuf,
        /// What the file system answered.
        #[source]
        source: std::io::Error,
    },
    /// The generator's program could not be run to its end.
    #[error("the generator's program could not be run to its end")]
    Program(#[source] atomos_syscall_process::supervision::Error),
    /// The program wrote no report.
    #[error(
        "the generator's program ended ({exit}) and wrote no report; its output is in {}",
        output.display()
    )]
    Unreported {
        /// How it ended.
        exit: i32,
        /// Where its output is kept.
        output: PathBuf,
    },
    /// The report is out of its form.
    #[error("the generator's report is out of its form")]
    Report(#[source] atomos_test_world::exploration::Error),
    /// The report is another generator's or another seed's.
    #[error(
        "the report is of {reported} from seed {seed}, not of {asked} from seed {given}: another program than the registry's wrote it"
    )]
    Another {
        /// The generator it reports.
        reported: String,
        /// The seed it reports.
        seed: u64,
        /// The generator asked.
        asked: &'static str,
        /// The seed given.
        given: u64,
    },
    /// The run is no line of the record.
    #[error("the run could not be written as a line of the exploration's record")]
    Unrecorded(#[source] atomos_tsv::Unwritable),
    /// The record is out of its form.
    #[error("the exploration's record is out of its form")]
    Misread(#[from] record::Misread),
}

/// The command of `exploration` or `__exploration` `invocation` names,
/// run, saying what it does on `output`: what the process exits with.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    Ok(match asked(invocation)? {
        Ok(command) => answered(command, &Program::cargo(), output),
        Err(misused) => {
            output.error(&format!(
                "{}: {}",
                path_of(invocation),
                atomos_error::said(&misused)
            ));
            ExitCode::from(crate::task::USAGE)
        }
    })
}

/// `command` done, a generator's program run by `cargo` -- the cargo that
/// runs the driver, or a test's stand-in --, in the checkout the current
/// directory is in: what the process exits with.
pub fn answered(command: Command, cargo: &Program, output: &Output) -> ExitCode {
    let ran = match command {
        Command::List => {
            output.answer(&listed());
            Ok(ExitCode::SUCCESS)
        }
        Command::Map(file) => file
            .map_or_else(
                || {
                    let here = std::env::current_dir().map_err(Failure::Here)?;
                    let root = crate::repository::root(&here).map_err(Failure::Checkout)?;
                    Ok(root.join("target").join("exploration").join(RECORD))
                },
                Ok,
            )
            .and_then(|file| read_record(&file))
            .map(|runs| {
                output.answer(&record::map(&runs));
                ExitCode::SUCCESS
            }),
        Command::Turn { record, budget } => read_record(&record.join(RECORD)).and_then(|runs| {
            let names: Vec<&str> = GENERATORS.iter().map(|each| each.name).collect();
            // The registry holds a generator: the turn is always one.
            let generator = record::turn(&names, &runs)
                .and_then(registered)
                .unwrap_or(&GENERATORS[0]);
            let asked = Asked {
                generator,
                seed: None,
                budget: Some(budget.unwrap_or(generator.budget.as_secs())),
                record: Some(record),
            };
            in_the_checkout(&asked, cargo, output)
        }),
        Command::Run(asked) => in_the_checkout(&asked, cargo, output),
    };
    ran.unwrap_or_else(|failure| {
        output.error(&atomos_error::said(&failure));
        ExitCode::FAILURE
    })
}

/// The registry, a generator a line: its name, its program, its part and
/// its kind of trouble.
#[must_use]
pub fn listed() -> String {
    let mut listed = String::new();
    for generator in GENERATORS {
        // Writing to a string does not fail.
        let _ = writeln!(
            listed,
            "{}\t{} --test {}\t{}: {}",
            generator.name, generator.package, generator.target, generator.part, generator.kind
        );
    }
    listed
}

/// What the file system answered of `path`, as the failure it is.
fn file(path: &Path) -> impl FnOnce(std::io::Error) -> Failure {
    let path = path.to_owned();
    move |source| Failure::File { path, source }
}

/// The runs the record at `path` holds: none where there is no record yet.
fn read_record(path: &Path) -> Result<Vec<Run>, Failure> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(record::read(&text)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(file(path)(error)),
    }
}

/// The directory `asked` is recorded in: the one it names, or the
/// checkout's own below `root`, `target/exploration`.
fn record_of(asked: &Asked, root: &Path) -> PathBuf {
    asked
        .record
        .clone()
        .unwrap_or_else(|| root.join("target").join("exploration"))
}

/// `asked` run from the root of the checkout the current directory is in,
/// its program run by `cargo`, and recorded.
fn in_the_checkout(asked: &Asked, cargo: &Program, output: &Output) -> Result<ExitCode, Failure> {
    let here = std::env::current_dir().map_err(Failure::Here)?;
    let root = crate::repository::root(&here).map_err(Failure::Checkout)?;
    let seed = if let Some(seed) = asked.seed {
        seed
    } else {
        let mut bytes = [0; 8];
        atomos_syscall_process::random::fill(&mut bytes).map_err(Failure::Seed)?;
        u64::from_le_bytes(bytes)
    };
    let name = asked.generator.name;
    output.note(&format!(
        "exploration run {name}: seed {seed} -- `cargo xtask exploration run {name} --seed \
         {seed}` runs it again"
    ));
    let record = record_of(asked, &root);
    let revision = crate::repository::asked(&root, &["rev-parse", "--short=12", "HEAD"], None)
        .map_err(Failure::Revision)?;
    let run = explored(
        asked,
        seed,
        &record,
        String::from_utf8_lossy(&revision).trim(),
        &|report| program(cargo, &root, asked, seed, report),
    )?;
    let line = run.line().map_err(Failure::Unrecorded)?;
    let path = record.join(RECORD);
    appended(&path, &line).map_err(file(&path))?;
    let said = format!(
        "exploration run {name} {} (seed {seed}): {}",
        run.report.verdict.word(),
        run.report.said
    );
    if run.report.verdict.red() {
        output.error(&said);
        return Ok(ExitCode::from(FOUND));
    }
    output.note(&said);
    Ok(ExitCode::SUCCESS)
}

/// The generator `asked` names, as `cargo` runs its program from `root`:
/// the seed, the budget and the report's file handed to it.
#[must_use]
pub fn program(cargo: &Program, root: &Path, asked: &Asked, seed: u64, report: &Path) -> Program {
    let generator = asked.generator;
    let program = cargo
        .clone()
        .args([
            "test",
            "--locked",
            "-p",
            generator.package,
            "--test",
            generator.target,
        ])
        .current_dir(root)
        .env(SEED_VARIABLE, seed.to_string())
        .env(REPORT_VARIABLE, report);
    match asked.budget {
        Some(budget) => program.env(BUDGET_VARIABLE, budget.to_string()),
        None => program,
    }
}

/// The generator `asked` names run as `program` makes it -- given the
/// report's file -- from `seed`, its output and report kept in a directory
/// of the run's own under `record`: the run, as the record keeps it.
///
/// # Errors
///
/// [`Failure`]: the program could not be run, wrote no report, or one of
/// another generator or seed.
pub fn explored(
    asked: &Asked,
    seed: u64,
    record: &Path,
    revision: &str,
    program: &dyn Fn(&Path) -> Program,
) -> Result<Run, Failure> {
    let generator = asked.generator;
    // A directory of the run's own, never another's: its name the
    // generator's and the seed's, and what makes it new.
    let runs = record.join("runs");
    let evidence = std::fs::create_dir_all(&runs)
        .and_then(|()| {
            tempfile::Builder::new()
                .prefix(&format!("{}-{seed}-", generator.name))
                .tempdir_in(&runs)
        })
        .map(tempfile::TempDir::keep)
        .map_err(file(&runs))?;
    let report_path = evidence.join("report");
    let within = BUILD + Duration::from_secs(asked.budget.unwrap_or(0));
    let said = program(&report_path)
        .output(within)
        .map_err(Failure::Program)?;
    let output_path = evidence.join("output.log");
    let mut kept = said.output;
    kept.extend_from_slice(&said.errors);
    std::fs::write(&output_path, kept).map_err(file(&output_path))?;
    let line = match std::fs::read_to_string(&report_path) {
        Ok(line) => line,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Failure::Unreported {
                exit: said.exit.status(),
                output: output_path,
            });
        }
        Err(error) => return Err(file(&report_path)(error)),
    };
    let report: Report = atomos_test_world::exploration::read(&line).map_err(Failure::Report)?;
    if report.generator != generator.name || report.seed != seed {
        return Err(Failure::Another {
            reported: report.generator,
            seed: report.seed,
            asked: generator.name,
            given: seed,
        });
    }
    Ok(Run {
        ended_at: Second::now(),
        revision: revision.to_owned(),
        part: generator.part.to_owned(),
        kind: generator.kind.to_owned(),
        method: generator.method.to_owned(),
        report,
        evidence: evidence.display().to_string(),
    })
}

#[cfg(test)]
mod tests;

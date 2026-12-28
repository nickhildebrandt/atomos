// SPDX-License-Identifier: Apache-2.0

//! A test step's programs, run side by side (decision 0144; Q-334,
//! measurement 0133): the runner of the stages' test steps, `cargo xtask
//! __programs`, which slice CI-6 of decision 0200 ported from
//! `ci/test-programs.py`, deleted with the port.
//!
//! `cargo test` starts a step's test programs one after another, each when
//! the one before it has ended: a program whose last test waits on a
//! server, or whose tests are fewer than the cores, leaves the machine idle
//! until it ends, and the next waits for it. Every step that runs cargo's
//! tests therefore asks cargo only how it starts each program, and the
//! programs are run here, several at a time, the slowest first. The
//! commands, none a person types ([`PROGRAMS`]):
//!
//! - `record FILE PROGRAM [ARGUMENT...]`: cargo's runner for a step's
//!   recording pass (`target.<host>.runner`), which notes how cargo starts
//!   `PROGRAM` and runs nothing ([`recorded`]); every word after `FILE` is
//!   the program's own;
//! - `targets RECORDED MESSAGES`: each program of `RECORDED` given the
//!   target of its crate cargo built it from, as `MESSAGES`, cargo's
//!   artifact messages of the step's build, say it ([`targets`]); refused,
//!   writing nothing, where they name no target of a program;
//! - `stale RECORDED...`: each recording with a program whose binaries
//!   another build has replaced since, a line each;
//! - `again RECORDED HANDED TO HANDING`: the programs of `RECORDED`, which
//!   cargo handed the arguments of the file `HANDED`, written to `TO` as
//!   cargo starts them handed those of `HANDING`; refused, writing nothing,
//!   where one was not handed exactly those or a binary it starts was built
//!   again since;
//! - `run --jobs COUNT --floor SECONDS --ceiling SECONDS --history FILE
//!   --timings FILE --tier TIER --commit COMMIT --results DIRECTORY
//!   --machine-bound FILE --jobserver environment|none --forking FILE`:
//!   every program of the steps its standard input names, side by side
//!   ([`schedule`]), each admitted from the run's jobserver its environment
//!   names ([`pool`]) -- `none` where it is started outside a run, by a
//!   test -- and run in the network [`bound`] says, made as [`network`]
//!   makes it, and each of its tests that starts a process alone, in a
//!   process of its own ([`forking`]);
//! - `enter [--runner ID] --network own|machine [--ports LOW-HIGH] --
//!   PROGRAM [ARGUMENT...]`: the stage of the driver's own every program is
//!   started through, in its
//!   network ([`network`]), which fails the program that leaves a process
//!   running ([`stage`]);
//! - `bond STAGE -- PROGRAM [ARGUMENT...]`: the program bound to its stage,
//!   which it turns into ([`stage::bond`]).

pub mod bound;
pub mod forking;
pub mod kept;
pub mod network;
pub mod pool;
pub mod recorded;
pub mod schedule;
pub mod stage;
pub mod targets;

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_arguments::{
    Argument, Arity, Command, Exit, Flag, Invocation, Kind, Operand, Order, Relation,
};
use atomos_output::Output;

use crate::model::Kept;
use crate::task::grammar::{
    BECOMING_EXITS, DONE, FAILED as FAILED_EXIT, FLOOR, HANGUP, HISTORY, INTERRUPTED, STAGE_EXITS,
    TASK_EXITS, TERMINATED, TIER, USAGE,
};
use crate::task::{self, Misread};

/// The status of a part that could not do its work: a file it could not
/// read or write.
const FAILED: u8 = 1;

/// What `run` exits with: the run's status ([`schedule::run`]), 128 and
/// the signal's number where one ended it.
static RUN_EXITS: &[&Exit] = &[
    &DONE,
    &FAILED_EXIT,
    &USAGE,
    &HANGUP,
    &INTERRUPTED,
    &TERMINATED,
];

/// `--jobs`: how many programs run at once, at most.
static JOBS: Flag = Flag::long("jobs", "run COUNT programs at once at the most")
    .takes(Argument::new("COUNT", Kind::Number));

/// `--ceiling`: the most a hang raises a deadline to.
static CEILING: Flag = Flag::long(
    "ceiling",
    "the most a hang raises a deadline to, and the bound of a program never measured, in whole \
     seconds",
)
.takes(Argument::new("SECONDS", Kind::Number));

/// `--timings`: the tree's history of the programs' times, which gives the
/// deadlines.
static TIMINGS: Flag = Flag::long(
    "timings",
    "the tree's history of the programs' times, which gives their deadlines",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--results`: where the steps' files are written.
static RESULTS: Flag = Flag::long("results", "write each step's files in DIRECTORY")
    .takes(Argument::new("DIRECTORY", Kind::Path));

/// `--machine-bound`: the list of the tests that need the machine.
static MACHINE_BOUND: Flag = Flag::long(
    "machine-bound",
    "the list of the tests that need the machine's network",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--jobserver`: the jobserver each program is admitted from.
static JOBSERVER: Flag = Flag::long(
    "jobserver",
    "admit each program from the run's jobserver its environment names (environment), or from \
     none (none), where it is started outside a run, by a test",
)
.takes(Argument::choice::<Jobserver>("JOBSERVER"));

/// `--forking`: the list of the tests that start a process.
static FORKING: Flag = Flag::long(
    "forking",
    "run each test the list in FILE names alone, in a process of its own",
)
.takes(Argument::new("FILE", Kind::Path));

/// Which jobserver `run` admits each program from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Jobserver {
    /// The run's, which its environment names and every cargo of the run
    /// draws on too ([`pool`]).
    Environment,
    /// None: the runner started outside a run, by a test.
    Unused,
}

atomos_arguments::choice!(Jobserver {
    ["environment"] => Environment,
    ["none"] => Unused,
});

/// A recording of a step's programs.
const RECORDED: Operand = Operand::new(
    Argument::new("RECORDED", Kind::Path),
    Arity::One,
    "the recording of a step's programs",
);

/// A program and its arguments after `--`, as the stage and the bond take
/// them: the words of the one command they start.
const COMMAND: Operand = Operand::new(
    Argument::new("COMMAND", Kind::Text).read_as::<String>(),
    Arity::Some,
    "--, then the program to start and its arguments",
);

/// `__programs record`: cargo's runner of a step's recording pass.
pub static RECORD: Command = Command {
    description: "Cargo's runner of a step's recording pass (target.<host>.runner): how cargo \
                  starts PROGRAM -- its arguments, directory and environment -- noted in FILE, \
                  and nothing run. Every word after FILE is the program's own, an option among \
                  them.",
    order: Order::RequireOrder,
    operands: &[
        Operand::new(
            Argument::new("FILE", Kind::Path),
            Arity::One,
            "the recording the start is added to",
        ),
        Operand::new(
            Argument::new("PROGRAM", Kind::Text).read_as::<String>(),
            Arity::One,
            "the test program cargo starts",
        ),
        Operand::new(
            Argument::new("ARGUMENT", Kind::Text).read_as::<String>(),
            Arity::Any,
            "what cargo hands the program",
        ),
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "record",
        "Note how cargo starts a test program, and run nothing",
    )
};

/// `__programs targets`: each program given its crate's target.
pub static TARGETS: Command = Command {
    description: "Writes RECORDED again, each program with the target of its crate cargo built \
                  it from, as MESSAGES -- cargo's artifact messages of the step's build -- say \
                  it; writes nothing where they name no target of a program.",
    operands: &[
        RECORDED,
        Operand::new(
            Argument::new("MESSAGES", Kind::Path),
            Arity::One,
            "cargo's artifact messages of the step's build",
        ),
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "targets",
        "Give each recorded program the target cargo built it from",
    )
};

/// `__programs stale`: each recording a binary of which was built again.
pub static STALE: Command = Command {
    operands: &[Operand::new(
        Argument::new("RECORDED", Kind::Path),
        Arity::Some,
        "a recording of a step's programs",
    )],
    exits: TASK_EXITS,
    ..Command::named(
        "stale",
        "Name each recording a binary of which was built again since",
    )
};

/// `__programs again`: a step's programs as cargo starts them for
/// another's arguments.
pub static AGAIN: Command = Command {
    description: "The programs of RECORDED, which cargo handed the arguments of the file HANDED, \
                  written to TO as cargo starts them handed those of HANDING; nothing written \
                  where one was not handed exactly those, or a binary it starts was built again \
                  since.",
    operands: &[
        RECORDED,
        Operand::new(
            Argument::new("HANDED", Kind::Path),
            Arity::One,
            "the arguments cargo handed the recorded step, each ended by a NUL",
        ),
        Operand::new(
            Argument::new("TO", Kind::Path),
            Arity::One,
            "the recording to write",
        ),
        Operand::new(
            Argument::new("HANDING", Kind::Path),
            Arity::One,
            "the arguments this step hands, each ended by a NUL",
        ),
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "again",
        "Write a step's programs again, handed another step's arguments",
    )
};

/// `__programs run`: the programs of the steps on standard input, side by
/// side.
pub static RUN: Command = Command {
    description: "Every program of the steps standard input names -- a line each: its number, \
                  its deadline, its recording and its network -- run side by side, the slowest \
                  first, each admitted from the jobserver --jobserver says and run in its \
                  network, its time kept in --timings and its step's files written in \
                  --results. Each test --forking lists, one that starts a process, runs alone, \
                  in a process of its own.",
    flags: &[
        &JOBS,
        &FLOOR,
        &CEILING,
        &HISTORY,
        &TIMINGS,
        &TIER,
        &crate::task::grammar::COMMIT,
        &RESULTS,
        &MACHINE_BOUND,
        &JOBSERVER,
        &FORKING,
    ],
    relations: &[
        Relation::AtLeastOne(&[&JOBS]),
        Relation::AtLeastOne(&[&FLOOR]),
        Relation::AtLeastOne(&[&CEILING]),
        Relation::AtLeastOne(&[&HISTORY]),
        Relation::AtLeastOne(&[&TIMINGS]),
        Relation::AtLeastOne(&[&TIER]),
        Relation::AtLeastOne(&[&crate::task::grammar::COMMIT]),
        Relation::AtLeastOne(&[&RESULTS]),
        Relation::AtLeastOne(&[&MACHINE_BOUND]),
        Relation::AtLeastOne(&[&JOBSERVER]),
        Relation::AtLeastOne(&[&FORKING]),
    ],
    exits: RUN_EXITS,
    ..Command::named(
        "run",
        "Run every program of the steps on standard input, side by side",
    )
};

/// `__programs enter`: the stage every test program is started through.
pub static ENTER: Command = Command {
    description: "Starts PROGRAM in its network -- bound to its runner where --runner names one, \
                  its ephemeral ports kept to --ports where they are named -- and waits for it: \
                  ends as the program did, 125 where it passed and left a process running, 126 \
                  where it was not started.",
    order: Order::RequireOrder,
    flags: &[&network::RUNNER, &network::NETWORK, &network::PORTS],
    operands: &[
        Operand::new(
            Argument::new("PROGRAM", Kind::Path).read_as::<String>(),
            Arity::One,
            "the test program it starts",
        ),
        Operand::new(
            Argument::new("ARGUMENT", Kind::Text).read_as::<String>(),
            Arity::Any,
            "the program's own arguments",
        ),
    ],
    relations: &[Relation::AtLeastOne(&[&network::NETWORK])],
    exits: STAGE_EXITS,
    ..Command::named(
        "enter",
        "Start a test program in its network, and fail what it leaves",
    )
};

/// `__programs bond`: the program bound to its stage.
pub static BOND: Command = Command {
    description: "This process bound to its stage, whose ID is STAGE, and turned into the \
                  program, with the environment it was handed; 126 where it was not.",
    order: Order::RequireOrder,
    operands: &[
        Operand::new(
            Argument::new("STAGE", Kind::Number).read_as::<u32>(),
            Arity::One,
            "the stage's process ID",
        ),
        COMMAND,
    ],
    exits: BECOMING_EXITS,
    ..Command::named(
        "bond",
        "Bind this process to its stage, and turn into the program",
    )
};

/// `__programs`: a test step's programs, as cargo starts them.
pub static PROGRAMS: Command = Command {
    shown: false,
    commands: &[&RECORD, &TARGETS, &STALE, &AGAIN, &RUN, &ENTER, &BOND],
    ..Command::named(
        "__programs",
        "Record and run a test step's programs, as cargo starts them",
    )
};

/// Why a part could not do its work.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A recording could not be made, read or written.
    #[error(transparent)]
    Recorded(#[from] recorded::Error),
    /// Cargo's artifact messages name no target of a program, or one no
    /// test identity names.
    #[error(transparent)]
    Targets(#[from] targets::Error),
    /// Cargo's artifact messages could not be read.
    #[error("{} could not be read", path.display())]
    Messages {
        /// The file of the messages.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A program was not handed what its step handed it, or a binary it
    /// starts was built again since.
    #[error(
        "a program was not handed the arguments the step it was recorded for handed it, or a \
         binary it starts was built again since"
    )]
    Unhanded,
    /// A count below its least.
    #[error("{what} is {count}, not a count of at least {least}")]
    Count {
        /// What it counts.
        what: &'static str,
        /// The count given.
        count: u64,
        /// The least it may be.
        least: u64,
    },
    /// The steps could not be read from standard input.
    #[error("the steps could not be read")]
    Input(#[source] std::io::Error),
    /// The driver's own program, the namespace's stage, cannot be named.
    #[error("the driver's own program cannot be named")]
    Driver(#[source] std::io::Error),
    /// The list of the tests that need the machine, or of those that start
    /// a process, could not be read.
    #[error(transparent)]
    Bound(#[from] bound::Error),
    /// The steps could not be run.
    #[error(transparent)]
    Schedule(#[from] schedule::Error),
    /// The jobserver it was told to draw on is none it can.
    #[error(transparent)]
    Pool(#[from] pool::Error),
    /// It was told to draw on the jobserver its environment names, and
    /// none names one.
    #[error(
        "told to draw on the run's jobserver, and none of {} names one",
        pool::VARIABLES.join(", ")
    )]
    Unpooled,
    /// The descriptors the runner was started with could not be kept from
    /// its programs.
    #[error("the descriptors the runner was started with could not be kept from its programs")]
    Descriptors(#[source] atomos_syscall_process::Errno),
}

/// What `run` was asked, as the tree read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// How many programs run at once, at most: at least one.
    pub jobs: u64,
    /// The least deadline, in seconds.
    pub floor: u64,
    /// The most a hang raises a deadline to, in seconds.
    pub ceiling: u64,
    /// The machine's history.
    pub history: PathBuf,
    /// The tree's history.
    pub timings: PathBuf,
    /// The tier the times are kept under.
    pub tier: Kept,
    /// The commit the times are kept with.
    pub commit: String,
    /// Where the steps' files are written.
    pub results: PathBuf,
    /// The list of the tests that need the machine.
    pub bound: PathBuf,
    /// The jobserver each program is admitted from.
    pub jobserver: Jobserver,
    /// The list of the tests that start a process.
    pub forking: PathBuf,
}

/// A command of `__programs`, as the tree read it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Task {
    /// `record`: the recording, the program and its arguments.
    Record {
        /// The recording.
        file: PathBuf,
        /// The program.
        program: String,
        /// Its arguments.
        arguments: Vec<String>,
    },
    /// `targets`: the recording and cargo's messages.
    Targets {
        /// The recording.
        recorded: PathBuf,
        /// Cargo's artifact messages.
        messages: PathBuf,
    },
    /// `stale`: the recordings.
    Stale(Vec<PathBuf>),
    /// `again`: the recording, what it was handed, where to, what is handed.
    Again {
        /// The recording.
        recorded: PathBuf,
        /// What cargo handed it.
        handed: PathBuf,
        /// Where it is written again.
        to: PathBuf,
        /// What cargo hands it now.
        handing: PathBuf,
    },
    /// `run`.
    Run(Asked),
    /// `enter`: the program and where it starts.
    Enter(network::Entered),
    /// `enter`, its ports named for the machine's network
    /// ([`network::UNPAIRED`]).
    Unpaired,
    /// `bond`: the stage's ID, and the words after it.
    Bond(u32, Vec<String>),
}

/// The command `invocation` names, read.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
fn asked(invocation: &Invocation) -> Result<Task, Misread> {
    let command = invocation.command();
    let is = |declared: &Command| std::ptr::eq(command, declared);
    Ok(if is(&RECORD) {
        Task::Record {
            file: task::operand(invocation, 0)?,
            program: task::operand(invocation, 1)?,
            arguments: task::operands(invocation, 2)?,
        }
    } else if is(&TARGETS) {
        Task::Targets {
            recorded: task::operand(invocation, 0)?,
            messages: task::operand(invocation, 1)?,
        }
    } else if is(&STALE) {
        Task::Stale(task::operands(invocation, 0)?)
    } else if is(&AGAIN) {
        Task::Again {
            recorded: task::operand(invocation, 0)?,
            handed: task::operand(invocation, 1)?,
            to: task::operand(invocation, 2)?,
            handing: task::operand(invocation, 3)?,
        }
    } else if is(&ENTER) {
        match network::asked(invocation, bound::Network::default())? {
            Some((network, ports)) => {
                let mut program = vec![task::operand::<String>(invocation, 0)?];
                program.extend(task::operands::<String>(invocation, 1)?);
                Task::Enter(network::Entered {
                    runner: task::optional(invocation, &network::RUNNER)?,
                    network,
                    ports,
                    program,
                })
            }
            None => Task::Unpaired,
        }
    } else if is(&BOND) {
        Task::Bond(
            task::operand(invocation, 0)?,
            task::operands(invocation, 1)?,
        )
    } else {
        Task::Run(Asked {
            jobs: task::required(invocation, &JOBS)?,
            floor: task::required(invocation, &FLOOR)?,
            ceiling: task::required(invocation, &CEILING)?,
            history: task::required(invocation, &HISTORY)?,
            timings: task::required(invocation, &TIMINGS)?,
            tier: task::required(invocation, &TIER)?,
            commit: task::required(invocation, &crate::task::grammar::COMMIT)?,
            results: task::required(invocation, &RESULTS)?,
            bound: task::required(invocation, &MACHINE_BOUND)?,
            jobserver: task::required(invocation, &JOBSERVER)?,
            forking: task::required(invocation, &FORKING)?,
        })
    })
}

/// `cargo xtask __programs`, the command `invocation` names, saying what
/// it does through `output`: what the process exits with.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let asked = asked(invocation)?;
    let result = match asked {
        Task::Record {
            file,
            program,
            arguments,
        } => recorded::of_this_process(program, arguments)
            .and_then(|recorded| recorded::noted(&file, &recorded))
            .map(|()| ExitCode::SUCCESS)
            .map_err(Error::from),
        Task::Targets { recorded, messages } => targeted(&recorded, &messages),
        Task::Stale(paths) => recorded::stale(&paths)
            .map(|stale| {
                let mut said = String::new();
                for path in stale {
                    said.push_str(&path.display().to_string());
                    said.push('\n');
                }
                output.answer(&said);
                ExitCode::SUCCESS
            })
            .map_err(Error::from),
        Task::Again {
            recorded,
            handed,
            to,
            handing,
        } => again(&recorded, &handed, &to, &handing),
        Task::Run(asked) => run_steps(&asked, output),
        Task::Enter(entered) => return Ok(stage::enter(&entered, output)),
        Task::Unpaired => {
            output.error(&format!("__programs enter: {}", network::UNPAIRED));
            return Ok(ExitCode::from(USAGE.status));
        }
        Task::Bond(stage, words) => return Ok(stage::bond(stage, &words, output)),
    };
    Ok(said(output, result))
}

/// What a part came to: its status, or why it failed said and
/// [`FAILED`].
fn said(output: &Output, result: Result<ExitCode, Error>) -> ExitCode {
    result.unwrap_or_else(|error| {
        output.error(&format!("programs: {}", atomos_error::said(&error)));
        ExitCode::from(FAILED)
    })
}

/// The `targets` part: the recording at `recorded` written again, each
/// program with its target as cargo's artifact messages at `messages` say
/// it; left as it was where they name no target of one.
fn targeted(recorded: &Path, messages: &Path) -> Result<ExitCode, Error> {
    let programs = recorded::read(recorded)?;
    let said = std::fs::read_to_string(messages).map_err(|source| Error::Messages {
        path: messages.to_owned(),
        source,
    })?;
    recorded::write(recorded, &targets::targeted(&programs, &said)?)?;
    Ok(ExitCode::SUCCESS)
}

/// The `again` part.
fn again(recorded: &Path, handed: &Path, to: &Path, handing: &Path) -> Result<ExitCode, Error> {
    let programs = recorded::read(recorded)?;
    let before = recorded::handed(handed)?;
    let after = recorded::handed(handing)?;
    let taken = recorded::again(&programs, &before, &after).ok_or(Error::Unhanded)?;
    recorded::write(to, &taken)?;
    Ok(ExitCode::SUCCESS)
}

/// `count`, a count of `what` of at least `least`.
fn counted(what: &'static str, count: u64, least: u64) -> Result<u64, Error> {
    if count >= least {
        Ok(count)
    } else {
        Err(Error::Count { what, count, least })
    }
}

/// The `run` part, saying what it does through `output`.
fn run_steps(asked: &Asked, output: &Output) -> Result<ExitCode, Error> {
    // What its starter left open across the exec that started it -- the
    // CI's jobserver, which ci/legacy.sh is handed (decision 0200) -- is
    // no test program's: each starts with its standard streams alone. The
    // runner draws on the jobserver itself, by ends of its own.
    atomos_syscall_process::process::close_on_exec_from(3).map_err(Error::Descriptors)?;
    // The run's jobserver, which every cargo of the run draws on too, where
    // the stage says the runner's is one: never silently none.
    let pool = match asked.jobserver {
        Jobserver::Environment => Some(pool::Pool::of_environment()?.ok_or(Error::Unpooled)?),
        Jobserver::Unused => None,
    };
    let jobs = counted("the programs at once", asked.jobs, 1)?;
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .map_err(Error::Input)?;
    let steps = schedule::steps(&input)?;
    let setting = schedule::Setting {
        jobs: usize::try_from(jobs).unwrap_or(usize::MAX),
        floor: Duration::from_secs(asked.floor),
        ceiling: Duration::from_secs(asked.ceiling),
        history: asked.history.clone(),
        times: asked.timings.clone(),
        tier: asked.tier.word().to_owned(),
        kept_with: Some(asked.commit.clone()),
        results: asked.results.clone(),
        driver: std::env::current_exe().map_err(Error::Driver)?,
        bound: bound::MachineBound::read(&asked.bound)?,
        forking: forking::Forking::read(&asked.forking)?,
        order: schedule::Order::Slowest,
        ends_at_red: false,
    };
    Ok(ExitCode::from(schedule::run(
        &setting,
        &steps,
        &mut pool::Admission::new(pool),
        output,
    )?))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::process::ExitCode;

    use atomos_arguments::{Asked as Read, Environment, Error, Refusal, Why};

    use super::{Asked, Jobserver, Task, asked, counted, recorded};
    use crate::model::Kept;
    use crate::task::grammar::PROGRAM;

    /// `words`, after the program's name, read by the tree of `cargo
    /// xtask`: the command this module's handler reads of them, or the
    /// refusal.
    fn read(words: &[&str]) -> Result<Task, Error> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        match atomos_arguments::read(&PROGRAM, &words, &Environment::default())? {
            Read::Run(invocation) => {
                Ok(asked(&invocation)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))))
            }
            other => panic!("{words:?} asked {other:?}"),
        }
    }

    /// The refusal of `words`, with the usage status.
    fn refused(words: &[&str]) -> Refusal {
        match read(words) {
            Err(error) => {
                assert_eq!(error.status, 3, "{words:?}");
                error.refusal
            }
            Ok(task) => panic!("{words:?} read as {task:?}"),
        }
    }

    fn owned(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// The words of `__programs run`, each flag with its value.
    const RUN: [&str; 24] = [
        "__programs",
        "run",
        "--jobs",
        "4",
        "--floor",
        "1",
        "--ceiling",
        "1800",
        "--history",
        "h",
        "--timings",
        "t",
        "--tier",
        "feature",
        "--commit",
        "c",
        "--results",
        "r",
        "--machine-bound",
        "b",
        "--jobserver",
        "none",
        "--forking",
        "f",
    ];

    /// Verifies: REQ-CI-673. Technique: state transition. Oracle:
    /// specification -- the recording written again with each program's
    /// target where cargo's messages name them all, and left as it was,
    /// the part failing, where they name none or cannot be read.
    #[test]
    fn the_targets_part_writes_each_program_s_target_into_its_recording() {
        let directory = tempfile::tempdir().expect("the test's own files");
        let path = directory.path().join("0.recorded");
        let messages = directory.path().join("0.messages");
        let program = recorded::Recorded::new(
            "/t/linked-3".to_owned(),
            Vec::new(),
            "/t".to_owned(),
            BTreeMap::new(),
        );
        recorded::write(&path, std::slice::from_ref(&program)).expect("recorded");
        let (output, _kept) = atomos_output::Output::kept(false);
        let part = |messages: &std::path::Path| {
            crate::task::dispatch(
                [
                    "xtask".to_owned(),
                    "__programs".to_owned(),
                    "targets".to_owned(),
                    path.display().to_string(),
                    messages.display().to_string(),
                ]
                .map(OsString::from)
                .to_vec(),
                &output,
            )
        };
        // Unread, and naming no target: the recording as it was.
        assert_eq!(part(&directory.path().join("none")), ExitCode::from(1));
        std::fs::write(&messages, "").expect("the messages");
        assert_eq!(part(&messages), ExitCode::from(1));
        assert_eq!(recorded::read(&path).expect("read"), vec![program.clone()]);
        std::fs::write(
            &messages,
            "{\"reason\":\"compiler-artifact\",\"target\":{\"kind\":[\"test\"],\"name\":\
             \"linked\"},\"executable\":\"/t/linked-3\"}\n",
        )
        .expect("the messages");
        assert_eq!(part(&messages), ExitCode::SUCCESS);
        let read = recorded::read(&path).expect("read");
        assert_eq!(
            read[0].target.as_ref().map(ToString::to_string),
            Some("test/linked".to_owned())
        );
    }

    /// Verifies: REQ-CI-611. Technique: boundary. Oracle: specification.
    /// A count at its least, above it, and below it.
    #[test]
    fn a_count_below_its_least_is_refused_saying_so() {
        assert_eq!(counted("the programs at once", 4, 1).ok(), Some(4));
        assert_eq!(counted("the programs at once", 1, 1).ok(), Some(1));
        assert_eq!(counted("the least deadline", 0, 0).ok(), Some(0));
        assert_eq!(
            counted("the programs at once", 0, 1).map_err(|error| error.to_string()),
            Err("the programs at once is 0, not a count of at least 1".to_owned())
        );
    }

    /// Verifies: REQ-CI-611. Technique: syntax, partition of each flag --
    /// every one named, in any order, by a whole name or a prefix; one
    /// missing, one with a value that is no number or no tier, one without
    /// its value, a word the command does not take. Oracle: specification
    /// (the tree: each flag required, `--floor` and `--ceiling` whole
    /// seconds, `--tier` a kept tier's word).
    #[test]
    fn the_run_s_values_are_read_each_by_its_flag() {
        let whole = Asked {
            jobs: 4,
            floor: 1,
            ceiling: 1800,
            history: PathBuf::from("h"),
            timings: PathBuf::from("t"),
            tier: Kept::FEATURE,
            commit: "c".to_owned(),
            results: PathBuf::from("r"),
            bound: PathBuf::from("b"),
            jobserver: Jobserver::Unused,
            forking: PathBuf::from("f"),
        };
        assert_eq!(read(&RUN).expect("read"), Task::Run(whole.clone()));
        // The run's jobserver, as a stage of the run names it.
        let mut pooled = RUN.to_vec();
        pooled[21] = "environment";
        assert_eq!(
            read(&pooled).expect("read"),
            Task::Run(Asked {
                jobserver: Jobserver::Environment,
                ..whole.clone()
            })
        );
        // In another order, a flag by a prefix, the tier none.
        let mut turned = RUN.to_vec();
        turned[2..].rotate_left(4);
        let at = turned.iter().position(|word| *word == "--machine-bound");
        turned[at.expect("there")] = "--machine";
        let tier = turned.iter().position(|word| *word == "feature");
        turned[tier.expect("there")] = "none";
        assert_eq!(
            read(&turned).expect("read"),
            Task::Run(Asked {
                tier: Kept::NONE,
                ..whole.clone()
            })
        );
        // No jobs at all reads; the module refuses it as it runs.
        let mut none = RUN.to_vec();
        none[3] = "0";
        assert!(matches!(read(&none), Ok(Task::Run(Asked { jobs: 0, .. }))));
        // Each flag missing.
        for (at, flag) in RUN.iter().enumerate().skip(2).step_by(2) {
            let missing: Vec<&str> = RUN
                .iter()
                .enumerate()
                .filter(|(place, _)| *place != at && *place != at + 1)
                .map(|(_, word)| *word)
                .collect();
            assert_eq!(
                refused(&missing),
                Refusal::Missing(vec![(*flag).to_owned()]),
                "{flag}"
            );
        }
        for (place, word, of) in [
            (3, "many", "--jobs"),
            (5, "soon", "--floor"),
            (7, "-1", "--ceiling"),
        ] {
            let mut wrong = RUN.to_vec();
            wrong[place] = word;
            assert!(
                matches!(
                    refused(&wrong),
                    Refusal::InvalidArgument { of: named, why: Why::Unreadable(_), .. }
                        if named == of
                ),
                "{word}"
            );
        }
        let mut tier = RUN.to_vec();
        tier[13] = "nightly";
        assert!(matches!(
            refused(&tier),
            Refusal::InvalidArgument {
                why: Why::Choices { .. },
                ..
            }
        ));
        let mut jobserver = RUN.to_vec();
        jobserver[21] = "sometimes";
        assert!(matches!(
            refused(&jobserver),
            Refusal::InvalidArgument {
                why: Why::Choices { .. },
                ..
            }
        ));
        // The former name of --timings, and a positional word.
        let mut former = RUN.to_vec();
        former[10] = "--times";
        assert!(matches!(refused(&former), Refusal::Scan(_)));
        assert_eq!(
            refused(&[&RUN[..], &["more"]].concat()),
            Refusal::ExtraOperand(OsString::from("more"))
        );
        assert!(matches!(
            refused(&[&RUN[..], &["--jobs"]].concat()),
            Refusal::Scan(_)
        ));
    }

    /// Verifies: REQ-CI-610. Technique: syntax, partition of each
    /// command's operands -- their number at its least and past it, and
    /// none -- and the runner's words cargo appends, options among them.
    /// Oracle: specification (cargo's runner: every word after FILE is the
    /// program's own, never an option of the driver's).
    #[test]
    fn every_command_reads_its_operands_and_cargo_s_words_are_the_program_s_own() {
        assert_eq!(
            read(&[
                "__programs",
                "record",
                "/s/0.recorded",
                "/t/window-01",
                "--exact",
                "a",
                "--help",
                "-v",
                "--",
                "b",
            ])
            .expect("read"),
            Task::Record {
                file: PathBuf::from("/s/0.recorded"),
                program: "/t/window-01".to_owned(),
                arguments: owned(&["--exact", "a", "--help", "-v", "--", "b"]),
            }
        );
        assert_eq!(
            read(&["__programs", "record", "/s/0.recorded", "/t/window-01"]).expect("read"),
            Task::Record {
                file: PathBuf::from("/s/0.recorded"),
                program: "/t/window-01".to_owned(),
                arguments: Vec::new(),
            }
        );
        assert_eq!(
            refused(&["__programs", "record", "/s/0.recorded"]),
            Refusal::MissingOperand("PROGRAM")
        );
        assert_eq!(
            read(&["__programs", "targets", "r", "m"]).expect("read"),
            Task::Targets {
                recorded: PathBuf::from("r"),
                messages: PathBuf::from("m"),
            }
        );
        assert_eq!(
            refused(&["__programs", "targets", "r"]),
            Refusal::MissingOperand("MESSAGES")
        );
        assert_eq!(
            read(&["__programs", "stale", "a", "b"]).expect("read"),
            Task::Stale(vec![PathBuf::from("a"), PathBuf::from("b")])
        );
        assert_eq!(
            refused(&["__programs", "stale"]),
            Refusal::MissingOperand("RECORDED")
        );
        assert_eq!(
            read(&["__programs", "again", "r", "h", "t", "n"]).expect("read"),
            Task::Again {
                recorded: PathBuf::from("r"),
                handed: PathBuf::from("h"),
                to: PathBuf::from("t"),
                handing: PathBuf::from("n"),
            }
        );
        assert_eq!(
            refused(&["__programs", "again", "r", "h", "t", "n", "x"]),
            Refusal::ExtraOperand(OsString::from("x"))
        );
        assert!(matches!(
            refused(&["__programs", "again", "", "h", "t", "n"]),
            Refusal::InvalidArgument { .. }
        ));
        assert!(matches!(
            refused(&["__programs", "nothing"]),
            Refusal::UnknownCommand { .. }
        ));
        assert_eq!(refused(&["__programs"]), Refusal::MissingCommand);
    }

    /// Verifies: REQ-CI-613, REQ-CI-612. Technique: syntax -- the stage's
    /// and the bond's words as their builders write them, the program's
    /// own options and `--`. Oracle: specification (the stage reads back
    /// exactly what its builder, [`super::network::command`], wrote; the
    /// bond's words reach [`super::stage::bond`] as written, its `--`
    /// among them, which the first operand made an operand).
    #[test]
    fn the_stage_and_the_bond_are_handed_exactly_their_builders_words() {
        let built: Vec<String> = super::network::command(
            std::path::Path::new("/driver"),
            Some(7),
            super::bound::Network::Own,
            Some(super::network::Ports { low: 1, high: 2 }),
            "/test",
            &owned(&["--exact", "a", "--", "-v", "--help"]),
        )
        .iter()
        .map(|word| word.to_string_lossy().into_owned())
        .collect();
        let after = built
            .iter()
            .position(|word| word == "/driver")
            .expect("the driver")
            + 1;
        let words: Vec<&str> = built[after..].iter().map(String::as_str).collect();
        assert_eq!(&words[..2], ["__programs", "enter"]);
        assert_eq!(
            read(&words).expect("read"),
            Task::Enter(super::network::Entered {
                runner: Some(7),
                network: super::bound::Network::Own,
                ports: Some(super::network::Ports { low: 1, high: 2 }),
                program: owned(&["/test", "--exact", "a", "--", "-v", "--help"]),
            })
        );
        assert_eq!(
            read(&["__programs", "enter", "--network", "machine", "--", "/t"]).expect("read"),
            Task::Enter(super::network::Entered {
                runner: None,
                network: super::bound::Network::Machine,
                ports: None,
                program: owned(&["/t"]),
            })
        );
        assert_eq!(
            read(&[
                "__programs",
                "bond",
                "12",
                "--",
                "/usr/bin/setpriv",
                "--inh-caps=-all"
            ])
            .expect("read"),
            Task::Bond(12, owned(&["--", "/usr/bin/setpriv", "--inh-caps=-all"]))
        );
        assert!(matches!(
            refused(&["__programs", "bond", "seven", "--", "/bin/true"]),
            Refusal::InvalidArgument { of, .. } if of == "STAGE"
        ));
        assert_eq!(
            refused(&["__programs", "bond", "12"]),
            Refusal::MissingOperand("COMMAND")
        );
    }

    /// Verifies: REQ-CI-613. Technique: partition over the stage's
    /// options -- each out of its form once, an inverted range of ports,
    /// ports for the machine's network. Oracle: specification (the tree
    /// refuses each by its option before the kernel is handed anything;
    /// ports on the machine's network are no stage's to keep).
    #[test]
    fn the_stage_refuses_its_options_out_of_their_form_by_name() {
        let enter = |words: &[&str]| {
            let mut given = vec!["__programs", "enter"];
            given.extend(words);
            given.extend(["--", "/t"]);
            given.into_iter().map(str::to_owned).collect::<Vec<_>>()
        };
        for (words, of) in [
            (
                &["--network", "own", "--ports", "41023-40000"][..],
                "--ports",
            ),
            (&["--network", "own", "--ports", "1"], "--ports"),
            (&["--network", "own", "--ports", "a-2"], "--ports"),
            (&["--network", "world"], "--network"),
            (&["--runner", "seven", "--network", "own"], "--runner"),
        ] {
            let words = enter(words);
            let words: Vec<&str> = words.iter().map(String::as_str).collect();
            assert!(
                matches!(refused(&words), Refusal::InvalidArgument { of: named, .. } if named == of),
                "{words:?}"
            );
        }
        let bare = enter(&[]);
        let bare: Vec<&str> = bare.iter().map(String::as_str).collect();
        assert!(matches!(refused(&bare), Refusal::Missing(_)), "{bare:?}");
        let portless = enter(&["--ports", "1-2"]);
        let portless: Vec<&str> = portless.iter().map(String::as_str).collect();
        assert!(
            matches!(refused(&portless), Refusal::Missing(_)),
            "{portless:?}"
        );
        assert!(matches!(
            refused(&["__programs", "enter", "--network", "machine"]),
            Refusal::MissingOperand(_)
        ));
        assert_eq!(
            read(&[
                "__programs",
                "enter",
                "--network",
                "machine",
                "--ports",
                "1-2",
                "--",
                "/t"
            ])
            .expect("read"),
            Task::Unpaired
        );
    }

    /// Verifies: CLI-051, M3.221 (the review of the port, finding 3).
    /// Technique: the whole domain of the commands that start a test
    /// program. Oracle: specification (each declares the statuses it ends
    /// with: 126 where the program was not started, and the stage 125
    /// where it passed and left a process running; each one status of the
    /// program's, of one meaning).
    #[test]
    fn a_command_that_starts_a_test_program_declares_the_statuses_it_ends_with() {
        use crate::task::grammar::{LEFT_RUNNING, UNSTARTED};
        let statuses = |command: &atomos_arguments::Command| -> Vec<u8> {
            command.exits.iter().map(|exit| exit.status).collect()
        };
        assert_eq!(statuses(&super::ENTER), [0, 1, 3, 125, 126]);
        assert_eq!(statuses(&super::BOND), [0, 1, 3, 126]);
        assert_eq!(statuses(&crate::flakes::enter::ENTER), [0, 1, 3, 126]);
        assert_eq!(
            (LEFT_RUNNING.status, UNSTARTED.status),
            (super::stage::LEFT_RUNNING, super::stage::NOT_STARTED)
        );
        for exit in [&LEFT_RUNNING, &UNSTARTED] {
            assert!(
                PROGRAM
                    .exits
                    .iter()
                    .any(|declared| std::ptr::eq(*declared, exit)),
                "{}",
                exit.status
            );
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask __programs`: a test step's programs, run
//! side by side, each entered through its stage, declared for the tree; the
//! driver runs them (`atomos_ci::programs`).

use std::ffi::OsStr;

use atomos_arguments::{
    Argument, Arity, Command, Exit, Flag, FromArgument, Kind, Operand, Order, Relation, Unreadable,
};

use crate::grammar::{
    BECOMING_EXITS, COMMIT, DONE, FAILED, FLOOR, HANGUP, HISTORY, INTERRUPTED, STAGE_EXITS,
    TASK_EXITS, TERMINATED, TIER, USAGE,
};

/// What `run` exits with: the run's status (the driver's `schedule::run`), 128
/// and the signal's number where one ended it.
pub static RUN_EXITS: &[&Exit] = &[&DONE, &FAILED, &USAGE, &HANGUP, &INTERRUPTED, &TERMINATED];

/// `--jobs`: how many programs run at once, at most.
pub static JOBS: Flag = Flag::long("jobs", "run COUNT programs at once at the most")
    .takes(Argument::new("COUNT", Kind::Number));

/// `--ceiling`: the most a hang raises a deadline to.
pub static CEILING: Flag = Flag::long(
    "ceiling",
    "the most a hang raises a deadline to, and the bound of a program never measured, in whole \
     seconds",
)
.takes(Argument::new("SECONDS", Kind::Number));

/// `--timings`: the tree's history of the programs' times, which gives the
/// deadlines.
pub static TIMINGS: Flag = Flag::long(
    "timings",
    "the tree's history of the programs' times, which gives their deadlines",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--results`: where the steps' files are written.
pub static RESULTS: Flag = Flag::long("results", "write each step's files in DIRECTORY")
    .takes(Argument::new("DIRECTORY", Kind::Path));

/// `--machine-bound`: the list of the tests that need the machine.
pub static MACHINE_BOUND: Flag = Flag::long(
    "machine-bound",
    "the list of the tests that need the machine's network",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--jobserver`: the jobserver each program is admitted from.
pub static JOBSERVER: Flag = Flag::long(
    "jobserver",
    "admit each program from the run's jobserver its environment names (environment), or from \
     none (none), where it is started outside a run, by a test",
)
.takes(Argument::new("JOBSERVER", Kind::Choice(&JOBSERVERS)));

/// `--forking`: the list of the tests that start a process.
pub static FORKING: Flag = Flag::long(
    "forking",
    "run each test the list in FILE names alone, in a process of its own",
)
.takes(Argument::new("FILE", Kind::Path));

/// A recording of a step's programs.
pub const RECORDED: Operand = Operand::new(
    Argument::new("RECORDED", Kind::Path),
    Arity::One,
    "the recording of a step's programs",
);

/// A program and its arguments after `--`, as the stage and the bond take
/// them: the words of the one command they start.
pub const COMMAND: Operand = Operand::new(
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
        &COMMIT,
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
        Relation::AtLeastOne(&[&COMMIT]),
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
    flags: &[&RUNNER, &NETWORK, &PORTS],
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
    relations: &[Relation::AtLeastOne(&[&NETWORK])],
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

/// `--network`: the network a program runs in, of the driver's commands
/// that start one -- the stage's and the flakes stage's.
pub static NETWORK: Flag = Flag::long(
    "network",
    "the network it runs in: own, a user and a network namespace of its own with the loopback \
     alone, or machine, the machine's",
)
.takes(Argument::new("NETWORK", Kind::Choice(&NETWORKS)));

/// `--ports`: the ephemeral ports of a network of its own.
pub static PORTS: Flag = Flag::long(
    "ports",
    "the ephemeral ports of a network of its own, LOW to HIGH; the kernel's where none are named",
)
.takes(Argument::new("LOW-HIGH", Kind::Text).read_as::<Ports>());

/// `--runner`: the runner the stage binds itself to.
pub static RUNNER: Flag = Flag::long(
    "runner",
    "the process ID of the runner the stage binds itself to, whose end ends it; bound to none \
     where none is named",
)
.takes(Argument::new("ID", Kind::Number).read_as::<u32>());

/// The words `--jobserver` takes, in the order of the driver's
/// `Jobserver`, which a test of its holds: the run's jobserver its
/// environment names, or none.
pub const JOBSERVERS: [&[&str]; 2] = [&["environment"], &["none"]];

/// The words of the networks a program runs in, in the order of the
/// driver's `Network::ALL`, each its `Network::word`, which a test of its
/// holds: a network of its own, or the machine's.
pub const NETWORK_WORDS: [&str; 2] = ["own", "machine"];

/// The networks as `--network`'s choice.
pub const NETWORKS: [&[&str]; NETWORK_WORDS.len()] = crate::grammar::choices(&NETWORK_WORDS);

/// The ephemeral ports a program's network is kept to: `low` to `high`,
/// the one range of ports of the driver's commands -- the stage's and the
/// flakes stage's (`--ports`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ports {
    /// The lowest.
    pub low: u16,
    /// The highest.
    pub high: u16,
}

impl FromArgument for Ports {
    /// `LOW-HIGH`, its low end not above its high: an inverted range is
    /// refused here, by name, before the kernel is handed it.
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        word.to_str()
            .and_then(|said| said.split_once('-'))
            .and_then(|(low, high)| Some((low.parse().ok()?, high.parse().ok()?)))
            .filter(|(low, high): &(u16, u16)| low <= high)
            .map(|(low, high)| Self { low, high })
            .ok_or_else(|| Unreadable::because("no range of ports, LOW-HIGH, LOW not above HIGH"))
    }
}

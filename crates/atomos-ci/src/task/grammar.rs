// SPDX-License-Identifier: Apache-2.0

//! The command line of `cargo xtask`, declared as data in the model of
//! `atomos-arguments`, atomos's one reader of command lines (the owner,
//! 2026-12-23, D-20261223-0659-4), in the grammar of the command-line
//! standard, `docs/cli/standard.md` (decision 0285): a top-level verb that
//! acts on the repository found upward from the working directory, or a
//! noun and one of its verbs -- nothing deeper -- each verb of the standard's
//! table or of the part of it `cargo xtask` argues for itself, `-v/--verbose`
//! and `--json` global and nothing else, `-n/--dry-run` on what changes
//! state, and no alias anywhere (roadmap M3.221).
//!
//! The tree is one: its root, the stage tiers' verbs and the flags several
//! commands take are declared here, each command of a module of the driver
//! beside the work it does, and `atomos-manual-build`'s commands with the
//! manual's (`crate::task::manual`), so that its help, its surface and
//! every reading of it are written from one declaration. A flag several
//! commands take is one `static` item they all name (CLI-035). Commands no
//! person types -- those the driver, `ci/legacy.sh`, cargo or a unit of the
//! CI's machines start -- begin with `__` and are hidden (CLI-006).

use atomos_arguments::{
    Argument, Arity, Command, Exit, Flag, Kind, Operand, Order, Program, Relation,
};

use crate::model::{Kept, Stage};

/// The program's name, as a person types it and as every refusal and the
/// help write it.
pub const NAME: &str = "cargo xtask";

/// Done, and what was asked holds.
pub static DONE: Exit = Exit {
    status: 0,
    meaning: "if what was asked was done and holds",
};

/// Failed.
pub static FAILED: Exit = Exit {
    status: 1,
    meaning: "if it failed, or what was asked does not hold",
};

/// Passed in part: the CI's status for a run that passed with a check that
/// did not run (decision 0200), and the like of each command's help; the
/// one table of `docs/cli/standard.md` takes its place with 26-clicontract
/// (roadmap M3.42).
pub static PARTLY: Exit = Exit {
    status: 2,
    meaning: "if it passed in part: something was skipped, held, unmet or unreadable",
};

/// The command line refused: the CI's usage status, which 26-clicontract
/// turns into the standard's 2 with every reader of it (roadmap M3.42).
pub static USAGE: Exit = Exit {
    status: 3,
    meaning: "if the command line is wrong; nothing was done",
};

/// Something found that a person must look at.
pub static FOUND: Exit = Exit {
    status: 4,
    meaning: "if something was found that a person must look at",
};

/// No verdict, to be asked again.
pub static AGAIN: Exit = Exit {
    status: 75,
    meaning: "if no verdict was reached: the machine unreachable, the measure too noisy",
};

/// A test program that passed and left a process running, which its stage
/// ended (`__programs enter`): one status, one meaning, in every command.
pub static LEFT_RUNNING: Exit = Exit {
    status: crate::programs::stage::LEFT_RUNNING,
    meaning: "if the program passed but left a process running, which was ended and said",
};

/// A test program that was never started: its stage, its bond or its
/// round's conditions failed before it, why said (`__programs enter`,
/// `__programs bond`, `__flakes enter`).
pub static UNSTARTED: Exit = Exit {
    status: crate::programs::stage::NOT_STARTED,
    meaning: "if the program was not started; why is said",
};

/// Ended by SIGHUP.
pub static HANGUP: Exit = Exit {
    status: 129,
    meaning: "if it was ended by SIGHUP, every job ended with it",
};

/// Ended by SIGINT.
pub static INTERRUPTED: Exit = Exit {
    status: 130,
    meaning: "if it was interrupted (SIGINT), every job ended with it",
};

/// Ended by SIGTERM.
pub static TERMINATED: Exit = Exit {
    status: 143,
    meaning: "if it was ended by SIGTERM, every job ended with it",
};

/// What a run of the pipeline exits with.
pub static RUN_EXITS: &[&Exit] = &[
    &DONE,
    &FAILED,
    &PARTLY,
    &USAGE,
    &HANGUP,
    &INTERRUPTED,
    &TERMINATED,
];

/// What a task that passes or fails exits with.
pub static TASK_EXITS: &[&Exit] = &[&DONE, &FAILED, &USAGE];

/// What a command that becomes a test program exits with -- the program's
/// own status where it started (`__programs bond`, `__flakes enter`).
pub static BECOMING_EXITS: &[&Exit] = &[&DONE, &FAILED, &USAGE, &UNSTARTED];

/// What the stage a test program is started through exits with -- the
/// program's own status where it started and left nothing running
/// (`__programs enter`).
pub static STAGE_EXITS: &[&Exit] = &[&DONE, &FAILED, &USAGE, &LEFT_RUNNING, &UNSTARTED];

/// What a task that may pass in part exits with.
pub static PARTLY_EXITS: &[&Exit] = &[&DONE, &FAILED, &PARTLY, &USAGE];

/// `-v/--verbose`: every program of atomos's one switch for detail (§6b,
/// CLI-038).
pub static VERBOSE: Flag = Flag::long(
    "verbose",
    "say everything every step logs, between the steps",
)
.short(b'v')
.global();

/// `--json`: the answer as one document of the one envelope (CLI-041).
pub static JSON: Flag =
    Flag::long("json", "answer as one JSON document on standard output").global();

/// `-n/--dry-run`: check everything, change nothing, say what would be
/// done (CLI-060).
pub static DRY_RUN: Flag = Flag::long(
    "dry-run",
    "check everything, change nothing, and say what would be done",
)
.short(b'n');

/// `-o/--output`: where the one file a command writes goes (CLI-025).
pub static OUTPUT: Flag = Flag::long("output", "write the file to PATH")
    .short(b'o')
    .takes(Argument::new("PATH", Kind::Path));

/// `--into`: the directory a command makes what it makes in.
pub static INTO: Flag = Flag::long(
    "into",
    "make what it makes in DIRECTORY (each command's help says where it is not named)",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// `--before`: a checkout as it was, which another is compared with.
pub static BEFORE: Flag = Flag::long("before", "the checkout compared with, as it was before")
    .takes(Argument::new("DIRECTORY", Kind::Path));

/// `--candidate`: what is held against the version before, or against a
/// reference -- the one meaning of the flag wherever it is (CLI-035).
pub static CANDIDATE: Flag = Flag::long(
    "candidate",
    "the candidate held against the version before or the reference: measure's checkout, trend \
     verify's trend",
)
.takes(Argument::new("PATH", Kind::Path));

/// `--onto`: the commit a stack or a branch is laid onto.
pub static ONTO: Flag = Flag::long("onto", "the commit laid onto, as Git names it")
    .takes(Argument::new("COMMIT", Kind::Text).read_as::<String>());

/// `--tier`: the tier a history's runs are kept under.
pub static TIER: Flag = Flag::long(
    "tier",
    "the tier the history kept the runs under: commit, feature, release, or none for a stage no tier runs",
)
.takes(Argument::choice::<Kept>("TIER"));

/// `--history`: a machine's history of the stages' times.
pub static HISTORY: Flag = Flag::long(
    "history",
    "the machine's history of times, a file of the CI's",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--floor`: the least deadline a job is given.
pub static FLOOR: Flag = Flag::long("floor", "the least deadline given, in whole seconds")
    .takes(Argument::new("SECONDS", Kind::Number));

/// `--ignored`: a test program's ignored tests alone.
pub static IGNORED: Flag = Flag::long("ignored", "the tests the program ignores, alone");

/// `--strict`: a check that did not run fails the run (CONTRIBUTING §10).
pub static STRICT: Flag = Flag::long(
    "strict",
    "fail where a check did not run, or a test in quarantine failed",
);

/// `--keep-going`: no job's failure ends another (archreview-r48 R48-5).
pub static KEEP_GOING: Flag = Flag::long(
    "keep-going",
    "run every job to its end whatever fails (the feature tier always does)",
);

/// `--part`: one part of the effect stage, on one machine.
pub static PART: Flag = Flag::long(
    "part",
    "run part INDEX of COUNT of the effect stage, named alone",
)
.takes(Argument::new("INDEX/COUNT", Kind::Text).read_as::<crate::partition::Part>());

/// `--message`: the commit message the commit stage holds to its rules.
pub static MESSAGE: Flag = Flag::long(
    "message",
    "the commit message the commit stage checks, as the commit hook hands it",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--commits`: the commits whose messages the commit stage holds.
pub static COMMITS: Flag = Flag::long(
    "commits",
    "the commits whose messages the commit stage checks, as Git names a range",
)
.takes(Argument::new("RANGE", Kind::Text).read_as::<String>());

/// `--record`: the run whose record a test is run again from (CLI-024).
pub static RECORD: Flag = Flag::long(
    "record",
    "run a test of this run again, as its stage ran it (with --only)",
)
.takes(Argument::new("RUN", Kind::Text).read_as::<String>());

/// `--only`: the test run again.
pub static ONLY: Flag = Flag::long("only", "the test of the run's record to run again")
    .takes(Argument::new("TEST", Kind::Text).read_as::<String>());

/// `--program`: the test program of a run the test is in.
pub static PROGRAM_FLAG: Flag = Flag::long(
    "program",
    "the test's program, where its name is in several",
)
.takes(Argument::new("KIND/NAME", Kind::Text).read_as::<String>());

/// `--times`: how often a test is run again.
pub static TIMES: Flag = Flag::long("times", "run it again COUNT times, one after the other")
    .takes(Argument::new("COUNT", Kind::Number).read_as::<std::num::NonZeroU32>())
    .default("1");

/// `--for`: the stages, or groups of them, whose tools are meant.
pub static FOR: Flag = Flag::long(
    "for",
    "the stages, or the groups all, compile, workspace and tests, comma-separated",
)
.takes(Argument::new("STAGE[,STAGE]...", Kind::Text).read_as::<crate::tools::Scope>());

/// The words of a registry as a choice's list (`Kind::Choice`), each the
/// one word of its value: the words of the one place a kind is declared --
/// the pipeline's stages and suites, the harness's claims and topics, the
/// bench's scenarios, the layout's checks -- and never a list of the
/// grammar's own, so that a new one needs no line here and a
/// later change to the registry meets nothing of the grammar.
#[must_use]
pub const fn choices<const N: usize>(
    words: &'static [&'static str; N],
) -> [&'static [&'static str]; N] {
    let mut choices: [&'static [&'static str]; N] = [&[]; N];
    let mut index = 0;
    while index < N {
        choices[index] = std::slice::from_ref(&words[index]);
        index += 1;
    }
    choices
}

/// The stages a tier's verb runs alone, where they are named.
const STAGES: Operand = Operand::new(
    Argument::choice::<Stage>("STAGE"),
    Arity::Any,
    "a stage to run alone, in the tier's manner; every stage of the tier where none is named",
);

/// The flags every tier's verb takes.
static TIER_FLAGS: [&Flag; 6] = [&DRY_RUN, &STRICT, &KEEP_GOING, &PART, &MESSAGE, &COMMITS];

/// `validate`: stage 1, the commit tier.
pub static VALIDATE: Command = Command {
    description: "Stage 1, before every commit: the tree read and held to its rules, nothing \
                  of the product compiled. With -n the plan is said and nothing is run. \
                  The commit hook runs the commit stage alone with the message it hands over.",
    flags: &TIER_FLAGS,
    operands: &[STAGES],
    examples: &[
        atomos_arguments::Example {
            line: "cargo xtask validate",
            says: "stage 1, the whole commit tier",
        },
        atomos_arguments::Example {
            line: "cargo xtask validate --message .git/COMMIT_EDITMSG commit",
            says: "the commit stage alone, on a message",
        },
    ],
    exits: RUN_EXITS,
    ..Command::named(
        "validate",
        "Run stage 1, the commit tier, or its stages named",
    )
};

/// `test`: stage 2, the feature tier; or a test of a run's record run again.
pub static TEST: Command = Command {
    description: "Stage 2, before a block is handed over: compiled, the tests of what changed. \
                  With -n the plan is said and nothing is run. With --record and --only, the \
                  test named is run again as its stage ran it in that run.",
    flags: &[
        &DRY_RUN,
        &STRICT,
        &KEEP_GOING,
        &PART,
        &MESSAGE,
        &COMMITS,
        &RECORD,
        &ONLY,
        &PROGRAM_FLAG,
        &TIMES,
    ],
    operands: &[STAGES],
    relations: &[
        Relation::Requires(&RECORD, &ONLY),
        Relation::Requires(&ONLY, &RECORD),
        Relation::Requires(&PROGRAM_FLAG, &RECORD),
        Relation::Requires(&TIMES, &RECORD),
        // A test run again is no run of the tier: none of a run's flags.
        Relation::Conflicts(&RECORD, &DRY_RUN),
        Relation::Conflicts(&RECORD, &STRICT),
        Relation::Conflicts(&RECORD, &KEEP_GOING),
        Relation::Conflicts(&RECORD, &PART),
        Relation::Conflicts(&RECORD, &MESSAGE),
        Relation::Conflicts(&RECORD, &COMMITS),
    ],
    examples: &[
        atomos_arguments::Example {
            line: "cargo xtask test",
            says: "stage 2, the whole feature tier",
        },
        atomos_arguments::Example {
            line: "cargo xtask test --dry-run",
            says: "what stage 2 would run, and why each job",
        },
        atomos_arguments::Example {
            line: "cargo xtask test clippy docbuild",
            says: "those stages alone, as the feature tier runs them",
        },
    ],
    exits: RUN_EXITS,
    ..Command::named("test", "Run stage 2, the feature tier, or its stages named")
};

/// `publish`: stage 3, the release tier.
pub static PUBLISH: Command = Command {
    description: "Stage 3, everything over the whole tree, the images booted. With -n the \
                  plan is said and nothing is run. The release's own steps -- its build, \
                  signature and publication -- follow it on the release's machines.",
    flags: &TIER_FLAGS,
    operands: &[STAGES],
    examples: &[atomos_arguments::Example {
        line: "cargo xtask publish --part 1/2 effect",
        says: "part 1 of 2 of the effect stage, on one machine",
    }],
    exits: RUN_EXITS,
    ..Command::named(
        "publish",
        "Run stage 3, the release tier, or its stages named",
    )
};

/// `doctor`: what this host lacks of `ci/tools.tsv` (Q-318).
pub static DOCTOR: Command = Command {
    flags: &[&FOR],
    examples: &[atomos_arguments::Example {
        line: "cargo xtask doctor",
        says: "every tool this host lacks, for every stage",
    }],
    exits: TASK_EXITS,
    ..Command::named("doctor", "Say every tool this host lacks, and its state")
};

/// `setup`: the host's tools installed (decision 0200).
pub static SETUP: Command = Command {
    description: "Installs what ci/tools.tsv lists for the stages named, or for every stage: \
                  sudo only for what needs root.",
    flags: &[&DRY_RUN, &FOR],
    examples: &[atomos_arguments::Example {
        line: "cargo xtask setup --for fuzz,mutation",
        says: "the tools of the fuzzing and mutation stages",
    }],
    exits: TASK_EXITS,
    ..Command::named("setup", "Install every tool this host lacks")
};

/// `format`: the lint stage's order mended in the working tree, then
/// rustfmt.
pub static FORMAT: Command = Command {
    description: "Puts every Rust file of the working tree in the order of section 5d's rules \
                  24 and 25, writes the width table from the Unicode Character Database and \
                  the owner table's entries again, then runs cargo fmt.",
    exits: TASK_EXITS,
    ..Command::named(
        "format",
        "Put the working tree in the form the lint stage holds",
    )
};

/// `stage list`: the stages and the tiers that run each.
pub static STAGE_LIST: Command = Command {
    exits: TASK_EXITS,
    ..Command::named(
        "list",
        "List the stages, in order, and the tiers that run each",
    )
};

/// The noun `stage`.
pub static STAGE: Command = Command {
    commands: &[&STAGE_LIST],
    ..Command::named("stage", "The pipeline's stages")
};

/// `coverage regenerate`: `ci/coverage-gaps.tsv` written from what the
/// coverage stage measured.
pub static COVERAGE_REGENERATE: Command = Command {
    description: "Runs the coverage stage alone, in no tier, writes ci/coverage-gaps.tsv from \
                  what it measured, then holds the coverage to it: a person's command, never \
                  a gate's, as a gate never writes what it judges.",
    flags: &[&DRY_RUN, &STRICT],
    exits: RUN_EXITS,
    ..Command::named(
        "regenerate",
        "Write the coverage gaps list from what is measured",
    )
};

/// The noun `coverage`.
pub static COVERAGE: Command = Command {
    commands: &[&COVERAGE_REGENERATE],
    ..Command::named("coverage", "How much of the code the tests reach")
};

/// `suite list`: every test in its suite.
pub static SUITE_LIST: Command = Command {
    exits: TASK_EXITS,
    ..Command::named(
        "list",
        "List every test in its suite and the stages that run it",
    )
};

/// The noun `suite`.
pub static SUITE: Command = Command {
    commands: &[&SUITE_LIST],
    ..Command::named("suite", "The suites a stage runs the tests of")
};

/// `history verify`: a history's times judged as its runs were.
pub static HISTORY_VERIFY: Command = Command {
    flags: &[&TIER],
    operands: &[Operand::new(
        Argument::new("HISTORY", Kind::Path),
        Arity::One,
        "the machine's history of the stages' times",
    )],
    relations: &[Relation::AtLeastOne(&[&TIER])],
    exits: TASK_EXITS,
    ..Command::named(
        "verify",
        "Judge a history's times as each of its runs was judged",
    )
};

/// The noun `history`.
pub static HISTORY_NOUN: Command = Command {
    commands: &[&HISTORY_VERIFY],
    ..Command::named("history", "A machine's history of the stages' times")
};

/// `deadline verify`: stage histories replayed against the jobs'
/// deadlines.
pub static DEADLINE_VERIFY: Command = Command {
    operands: &[Operand::new(
        Argument::new("HISTORY", Kind::Path),
        Arity::Some,
        "a machine's history of the stages' times",
    )],
    exits: TASK_EXITS,
    ..Command::named(
        "verify",
        "Replay stage histories against the deadlines of the jobs",
    )
};

/// The noun `deadline`.
pub static DEADLINE: Command = Command {
    commands: &[&DEADLINE_VERIFY],
    ..Command::named("deadline", "The deadline a job is held to")
};

/// `__job`: a job of the driver's own, as a run starts it.
pub static JOB: Command = Command {
    shown: false,
    order: Order::RequireOrder,
    operands: &[
        Operand::new(
            Argument::new("STAGE/NAME", Kind::Text).read_as::<String>(),
            Arity::One,
            "the job, as the run's plan names it",
        ),
        Operand::new(
            Argument::new("ARGUMENT", Kind::Text).read_as::<String>(),
            Arity::Any,
            "what the job's stage was handed",
        ),
    ],
    exits: RUN_EXITS,
    ..Command::named("__job", "Do a job of the driver's own, as a run starts it")
};

/// `__judge`: a run's times judged against a machine's history.
pub static JUDGE: Command = Command {
    shown: false,
    flags: &[&HISTORY, &TIER],
    operands: &[
        Operand::new(
            Argument::new("RECORDS", Kind::Path),
            Arity::Optional,
            "the directory of the run's QEMU tests' records",
        ),
        Operand::new(
            Argument::new("PHASES", Kind::Path),
            Arity::Optional,
            "the history of the QEMU tests' phases, added to",
        ),
    ],
    relations: &[
        Relation::AtLeastOne(&[&HISTORY]),
        Relation::AtLeastOne(&[&TIER]),
    ],
    exits: TASK_EXITS,
    ..Command::named("__judge", "Judge a run's times, read on standard input")
};

/// `--unmeasured`: the deadline of a name no run counts for.
pub static UNMEASURED: Flag = Flag::long(
    "unmeasured",
    "the deadline of a name no run counts for, in whole seconds",
)
.takes(Argument::new("SECONDS", Kind::Number));

/// `--counted`: the results of the runs a deadline is drawn from.
pub static COUNTED: Flag = Flag::long("counted", "the results whose runs count, a space between")
    .takes(Argument::new("RESULTS", Kind::Text).read_as::<String>());

/// `__deadlines`: the deadline of each name on standard input.
pub static DEADLINES: Command = Command {
    shown: false,
    flags: &[&HISTORY, &TIER, &FLOOR, &UNMEASURED, &COUNTED],
    relations: &[
        Relation::AtLeastOne(&[&HISTORY]),
        Relation::AtLeastOne(&[&TIER]),
        Relation::AtLeastOne(&[&FLOOR]),
        Relation::AtLeastOne(&[&UNMEASURED]),
        Relation::AtLeastOne(&[&COUNTED]),
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "__deadlines",
        "Say the deadline of each name on standard input",
    )
};

/// `--module`: the tests of one module alone.
pub static MODULE: Flag = Flag::long("module", "the tests of MODULE alone")
    .takes(Argument::new("MODULE", Kind::Text).read_as::<String>());

/// `__gating`: the tests a stage runs of a test program.
pub static GATING: Command = Command {
    shown: false,
    flags: &[&IGNORED, &MODULE],
    operands: &[Operand::new(
        Argument::new("IGNORED", Kind::Path),
        Arity::One,
        "the program's listing of its ignored tests",
    )],
    relations: &[Relation::Requires(&MODULE, &IGNORED)],
    exits: TASK_EXITS,
    ..Command::named(
        "__gating",
        "Name the tests a stage runs of a program's listing",
    )
};

/// `__suites`: the targets of a suite, as the stages run them.
pub static SUITES: Command = Command {
    shown: false,
    operands: &[
        Operand::new(
            Argument::choice::<crate::suites::Suite>("SUITE"),
            Arity::One,
            "the suite",
        ),
        Operand::new(
            Argument::new("CRATE", Kind::Text).read_as::<String>(),
            Arity::Any,
            "a crate whose targets are meant; every crate where none is named",
        ),
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "__suites",
        "Name the targets of a suite, a crate or a target a line",
    )
};

/// `__conservation`: a coverage run's processes that ended inside a call,
/// set apart.
pub static CONSERVATION: Command = Command {
    shown: false,
    operands: &[
        Operand::new(
            Argument::new("RUN", Kind::Path),
            Arity::One,
            "the coverage run's directory",
        ),
        Operand::new(
            Argument::new("LCOV", Kind::Path),
            Arity::One,
            "the export to write",
        ),
        Operand::new(
            Argument::new("TOOLS", Kind::Path),
            Arity::One,
            "LLVM's tools' directory",
        ),
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "__conservation",
        "Set apart a coverage run's processes ended in a call",
    )
};

/// `__shares`: the measured machines' records read off their shares.
pub static SHARES: Command = Command {
    shown: false,
    operands: &[
        Operand::new(
            Argument::new("SHARES", Kind::Path),
            Arity::One,
            "the directory of the machines' shares",
        ),
        Operand::new(
            Argument::new("RUN", Kind::Path),
            Arity::One,
            "the coverage run's directory",
        ),
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "__shares",
        "Read the measured machines' records off their shares",
    )
};

/// The root: `cargo xtask`, with every command beneath it.
pub static ROOT: Command = Command {
    description: "Every task of the atomos repository's own, acting on the repository found \
                  upward from the working directory: its pipeline, its generated files, its \
                  host's tools, its release and its harnesses.",
    flags: &[&VERBOSE, &JSON],
    commands: &[
        &VALIDATE,
        &TEST,
        &PUBLISH,
        &DOCTOR,
        &SETUP,
        &FORMAT,
        &crate::bench::MEASURE,
        &crate::frametrace::ANIMATION,
        &crate::binding::BINDING,
        &crate::continuous::CAMPAIGN,
        &crate::adopted::COMPONENT,
        &crate::task::manual::CORPUS,
        &COVERAGE,
        &DEADLINE,
        &crate::task::manual::DESKTOP,
        &crate::features::FEATURE,
        &crate::generate::FILE,
        &crate::fold::FOLD,
        &crate::frametrace::FRAME,
        &crate::bless::GOLDEN,
        &HISTORY_NOUN,
        &crate::frametrace::LATENCY,
        &crate::restructure::LAYOUT,
        &crate::hardware::MACHINE,
        &crate::task::manual::MANUAL,
        &crate::task::manual::ORACLE,
        &crate::partition::PART,
        &crate::task::manual::PROTOCOL,
        &crate::release::RELEASE,
        &crate::partition::RUN,
        &crate::bench::SCENARIO,
        &crate::schedule::SCHEDULE,
        &crate::task::manual::SEED,
        &crate::task::manual::SITE,
        &STAGE,
        &SUITE,
        &crate::frametrace::TRACE,
        &crate::hardware::compare::TREND,
        &crate::unicode::UNICODE,
        &crate::adopted::ADOPTED,
        &CONSERVATION,
        &crate::continuous::CONTINUOUS,
        &crate::control_groups::CONTROL_GROUPS,
        &DEADLINES,
        &crate::flakes::FLAKES,
        &GATING,
        &crate::task::manual::GENERATE,
        &JOB,
        &JUDGE,
        &crate::partition::PARTS,
        &crate::programs::PROGRAMS,
        &crate::recipes::RECIPES,
        &crate::release::RELEASE_INTERNAL,
        &SHARES,
        &SUITES,
        &crate::verdict::program::VERDICT,
    ],
    examples: &[
        atomos_arguments::Example {
            line: "cargo xtask doctor",
            says: "what this machine lacks of the tools the stages need",
        },
        atomos_arguments::Example {
            line: "cargo xtask validate",
            says: "stage 1, before every commit",
        },
        atomos_arguments::Example {
            line: "cargo xtask test",
            says: "stage 2, before a block is handed over",
        },
    ],
    exits: &[
        &DONE,
        &FAILED,
        &PARTLY,
        &USAGE,
        &FOUND,
        &crate::hardware::compare::MIXED_EXIT,
        &crate::hardware::compare::UNREAD_EXIT,
        &AGAIN,
        &LEFT_RUNNING,
        &UNSTARTED,
        &HANGUP,
        &INTERRUPTED,
        &TERMINATED,
    ],
    ..Command::named(NAME, "Run the atomos repository's own tasks")
};

/// `cargo xtask`'s command line: its tree, its usage status and every exit
/// status it gives.
pub static PROGRAM: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &[
        &DONE,
        &FAILED,
        &PARTLY,
        &USAGE,
        &FOUND,
        &crate::hardware::compare::MIXED_EXIT,
        &crate::hardware::compare::UNREAD_EXIT,
        &AGAIN,
        &LEFT_RUNNING,
        &UNSTARTED,
        &HANGUP,
        &INTERRUPTED,
        &TERMINATED,
    ],
};

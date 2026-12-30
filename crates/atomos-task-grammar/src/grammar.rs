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
//! in this crate's module of the same name, and `atomos-manual-build`'s
//! commands with the manual's ([`crate::manual`]), so that its help, its
//! surface and every reading of it are written from one declaration, which
//! both programs link and neither's work. A flag several
//! commands take is one `static` item they all name (CLI-035). Commands no
//! person types -- those the driver, `ci/legacy.sh`, cargo or a unit of the
//! CI's machines start -- begin with `__` and are hidden (CLI-006).

use std::ffi::OsStr;

use atomos_arguments::{
    Argument, Arity, Command, Exit, Flag, FromArgument, Kind, Operand, Order, Program, Relation,
    Unreadable,
};

use crate::model::{Kept, STAGE_CHOICES};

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

/// Passed in part: the CI's status for a run whose every job ran to its
/// end and whose every failure was classified by its run, each said
/// (decision 0424 point 4), and the like of each
/// command's help -- something held, unmet or unreadable; the one table of
/// `docs/cli/standard.md` takes its place with 26-clicontract (roadmap
/// M3.42).
pub static PARTLY: Exit = Exit {
    status: 2,
    meaning: "if it passed in part: every failure classified and said, or something held, \
              unmet or unreadable",
};

/// The command line refused: the CI's usage status, which 26-clicontract
/// turns into the standard's 2 with every reader of it (roadmap M3.42).
pub static USAGE: Exit = Exit {
    status: 3,
    meaning: "if the command line is wrong; nothing was done",
};

/// Not whole: the CI's status for a run in which a check did not run
/// (decision 0424 point 4: a skip has its own code),
/// and of a finding that waits for a person.
pub static FOUND: Exit = Exit {
    status: 4,
    meaning: "if it is not whole: a check did not run, or something was found that a person \
              must look at",
};

/// No verdict, to be asked again.
pub static AGAIN: Exit = Exit {
    status: 75,
    meaning: "if no verdict was reached: the machine unreachable, the measure too noisy, no \
              stage started, or a move of develop waits to be judged first",
};

/// A test program that passed and left a process running, which its stage
/// ended (`__programs enter`): one status, one meaning, in every command.
pub static LEFT_RUNNING: Exit = Exit {
    status: 125,
    meaning: "if the program passed but left a process running, which was ended and said",
};

/// A test program that was never started: its stage, its bond or its
/// round's conditions failed before it, why said (`__programs enter`,
/// `__programs bond`, `__flakes enter`).
pub static UNSTARTED: Exit = Exit {
    status: 126,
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
    &FOUND,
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

/// `--bound`: the most a run may take by its jobs' own deadlines, said in
/// seconds and nothing run -- what a gate bounds the run by from outside.
pub static BOUND: Flag = Flag::long(
    "bound",
    "say in seconds the most the run may take by its jobs' own deadlines, and run nothing",
);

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
    "the candidate held against the version before, its budgets or the reference: scenario \
     verify's and budget verify's checkout, trend verify's trend",
)
.takes(Argument::new("PATH", Kind::Path));

/// `--release`: the release a command means -- a release of Rust by its
/// version (`validate schedule`), a build's directory a website offers
/// for download (`build site`), or an upstream's release an item of the
/// upstream watch is of (`component confirm`): one name, one definition
/// (CLI-035).
pub static RELEASE: Flag = Flag::long(
    "release",
    "the release meant: validate schedule's, a version of Rust; build site's, the directory of a \
     build offered for download -- its files, SHA256SUMS and both signatures; component \
     confirm's, the upstream's version the watch's item is of",
)
.takes(Argument::new("RELEASE", Kind::Text).read_as::<String>());

/// `--commit`: the commit a command means, its full name -- the BSI's
/// repository's a catalogue is pinned at (`compliance update`), the one a
/// run's times are kept with (`__programs`): one name, one definition
/// (CLI-035).
pub static COMMIT: Flag = Flag::long(
    "commit",
    "the commit meant, its full name: compliance update's of the BSI's repository, forty \
     hexadecimal digits; __programs's, the one the times are kept with",
)
.takes(Argument::new("COMMIT", Kind::Text).read_as::<String>());

/// `--repository`: the repository a command acts on, where it is not the
/// one the working directory is in (CLI-035).
pub static REPOSITORY: Flag = Flag::long(
    "repository",
    "the repository at DIRECTORY, not the one the working directory is in",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// `--onto`: the commit a stack or a branch is laid onto.
pub static ONTO: Flag = Flag::long("onto", "the commit laid onto, as Git names it")
    .takes(Argument::new("COMMIT", Kind::Text).read_as::<String>());

/// `--tree`: a tree, as Git names it -- the one a run was on
/// (`validate times`, `history add`), or the one a landing lands
/// (`landing verify`).
pub static TREE: Flag = Flag::long(
    "tree",
    "the tree, as Git names it: a run's commit, - where none is known, or the tree a landing \
     lands, in full",
)
.takes(Argument::new("TREE", Kind::Text).read_as::<String>());

/// `--records`: records read -- the compositor's frame records (`frame
/// verify`), or the directory of a run's QEMU tests' records (`validate
/// times`).
pub static RECORDS: Flag = Flag::long(
    "records",
    "read the records at PATH: a file of the compositor's frame records, or the directory of a \
     run's QEMU tests' records",
)
.takes(Argument::new("PATH", Kind::Path));

/// `--tier`: the tier meant -- the one a history's runs are kept under, or
/// the one whose gate's files `setup corpus` lays: one name, one
/// definition (CLI-035).
pub static TIER: Flag = Flag::long(
    "tier",
    "the tier meant: commit, feature, after-landing, release, or none for a stage no tier runs \
     -- the one the history kept the runs under; setup corpus's, the one whose gate's files are \
     laid, every file in release and the sample in the others",
)
.takes(Argument::choice::<Kept>("TIER"));

/// `--within`: how long a command is given to end -- a run or a restart of
/// a machine under test, or the lay of the corpus: one name, one
/// definition (CLI-035).
pub static WITHIN: Flag = Flag::long(
    "within",
    "how long it is given to end, in whole seconds: at most a week where a machine is asked; \
     setup corpus's, where that is shorter than the bound of the bytes it fetches",
)
.takes(Argument::new("SECONDS", Kind::Number).read_as::<std::num::NonZeroU32>());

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

/// `--after-landing`: the tier after landing, run on `develop` after each
/// move by its runner (`atomos_ci::after_landing`): a tier of `test`'s, as the
/// feature tier is, asked by name.
pub static AFTER_LANDING: Flag = Flag::long(
    "after-landing",
    "run the tier after landing, as develop's runner does after each move: the docs whole, every \
     corpus replayed, the tests of the crates the landed range changed and the whole tree's \
     coverage",
);

/// `--first`: a change's first answer, the tests it affects nearest
/// first, ended at the first red (`atomos_ci::first_answer`).
pub static FIRST: Flag = Flag::long(
    "first",
    "answer first: check the crates the change affects, run their tests nearest first, and \
     end at the first red",
);

/// `--only`: the one test run, by its name: a test of a run's record run
/// again (`test --record`), or the test whose golden files are written
/// (`build golden`).
pub static ONLY: Flag = Flag::long("only", "run the one test named alone")
    .takes(Argument::new("TEST", Kind::Text).read_as::<String>());

/// `--job`: the job of a run whose log names the test run again.
pub static JOB_FLAG: Flag = Flag::long(
    "job",
    "the job whose log names the test, STAGE/NAME, where the run's logs name it in several",
)
.takes(Argument::new("JOB", Kind::Text).read_as::<String>());

/// `--program`: the test program of a run the test is in.
pub static PROGRAM_FLAG: Flag = Flag::long(
    "program",
    "the test's program, where its name is in several: its target as KIND/NAME, or its file",
)
.takes(Argument::new("KIND/NAME", Kind::Text).read_as::<String>());

/// `--times`: how often a test is run again.
pub static TIMES: Flag = Flag::long("times", "run it again COUNT times, one after the other")
    .takes(Argument::new("COUNT", Kind::Number).read_as::<std::num::NonZeroU32>())
    .default("1");

/// `--condition`: the row of the flakes stage's conditions a test is run
/// again under, counted from 1.
pub static CONDITION: Flag = Flag::long(
    "condition",
    "run it under the flakes stage's condition of this row, counted from 1",
)
.takes(Argument::new("ROW", Kind::Number).read_as::<std::num::NonZeroUsize>());

/// `--seed`: the seed of a condition's draw, as the flakes stage said it.
pub static SEED: Flag = Flag::long("seed", "the seed the failure said its row drew from")
    .takes(Argument::new("SEED", Kind::Text).read_as::<String>());

/// `--for`: the stages, or groups of them, whose tools are meant.
pub static FOR: Flag = Flag::long(
    "for",
    "the stages, or the groups all, compile, workspace and tests, comma-separated",
)
.takes(Argument::new("STAGE[,STAGE]...", Kind::Text).read_as::<crate::tools::Stages>());

/// The words of a list as a choice's list (`Kind::Choice`), each the one
/// word of its value: a kind's words declared once, beside the commands
/// that take them -- the pipeline's stages and suites, the harness's
/// claims and topics, the bench's scenarios, the layout's checks -- and the
/// driver's registry of the kind, which links the work, held to them word
/// for word in its order by a test of the driver's, so that what the tree
/// takes and what the driver reads are one list.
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

/// The stages `test` and `publish` run alone, where they are named.
const STAGES: Operand = Operand::new(
    Argument::new("STAGE", Kind::Choice(&STAGE_CHOICES)),
    Arity::Any,
    "a stage to run alone, in no tier, as the CI's stage of that name; the whole tier where none \
     is named",
);

/// `validate`: stage 1, the commit tier, run where no command beneath is
/// named; each `validate <what>` judges one thing of the tree.
pub static VALIDATE: Command = Command {
    description: "Stage 1, before every commit: the tree read and held to its rules, nothing \
                  of the product compiled. With -n the plan is said and nothing is run. Each \
                  command beneath judges one thing of the tree alone, and runs no stage.",
    flags: &[&DRY_RUN, &BOUND, &STRICT, &KEEP_GOING],
    commands: &[
        &crate::derive::VALIDATE_DERIVED,
        &crate::generate::VALIDATE_GENERATED,
        &crate::bless::VALIDATE_GOLDEN,
        &crate::features::VALIDATE_FEATURES,
        &crate::fold::VALIDATE_FOLD,
        &crate::restructure::VALIDATE_LAYOUT,
        &crate::schedule::VALIDATE_SCHEDULE,
        &crate::judging::VALIDATE_TIMES,
        &crate::manual::VALIDATE_MANUAL,
        &crate::manual::VALIDATE_COMPLIANCE,
        &crate::sysroot::VALIDATE_SYSROOT,
        &crate::admission::VALIDATE_DECLARATION,
    ],
    alone: true,
    examples: &[
        atomos_arguments::Example {
            line: "cargo xtask validate",
            says: "stage 1, the whole commit tier",
        },
        atomos_arguments::Example {
            line: "cargo xtask validate generated",
            says: "every generated file held to what its generator writes",
        },
    ],
    exits: RUN_EXITS,
    ..Command::named(
        "validate",
        "Run stage 1, the commit tier, or judge one thing of the tree",
    )
};

/// `test`: stage 2, the feature tier; a stage of the CI's alone, as `ci
/// <stage>` ran it; or a test of a run's record run again.
pub static TEST: Command = Command {
    description: "Stage 2, before a block is handed over: compiled, the tests of what changed. \
                  A stage named runs alone, in no tier, as the CI runs it, by the CI's name \
                  of it. With -n the plan is said and nothing is run. With --record and --only, \
                  the test named is run again as its stage ran it in that run; with --condition, \
                  under that row of the flakes stage's conditions. With --first, \
                  the change's first answer, in minutes: the crates it affects checked and \
                  their tests run nearest first, ended at the first red. With --after-landing, \
                  the tier after landing, which develop's runner runs after each move. The \
                  commit hook runs the commit stage alone with the message it hands over.",
    flags: &[
        &DRY_RUN,
        &BOUND,
        &STRICT,
        &KEEP_GOING,
        &PART,
        &MESSAGE,
        &COMMITS,
        &RECORD,
        &ONLY,
        &JOB_FLAG,
        &PROGRAM_FLAG,
        &TIMES,
        &CONDITION,
        &SEED,
        &FIRST,
        &AFTER_LANDING,
    ],
    operands: &[STAGES],
    relations: &[
        Relation::Requires(&RECORD, &ONLY),
        Relation::Requires(&ONLY, &RECORD),
        Relation::Requires(&JOB_FLAG, &RECORD),
        Relation::Requires(&PROGRAM_FLAG, &RECORD),
        Relation::Requires(&TIMES, &RECORD),
        Relation::Requires(&CONDITION, &RECORD),
        Relation::Requires(&SEED, &CONDITION),
        // A test run again is no run of the tier: none of a run's flags.
        Relation::Conflicts(&RECORD, &DRY_RUN),
        Relation::Conflicts(&RECORD, &BOUND),
        Relation::Conflicts(&RECORD, &STRICT),
        Relation::Conflicts(&RECORD, &KEEP_GOING),
        Relation::Conflicts(&RECORD, &PART),
        Relation::Conflicts(&RECORD, &MESSAGE),
        Relation::Conflicts(&RECORD, &COMMITS),
        // The first answer is no run of the tier either, nor a test again.
        Relation::Conflicts(&FIRST, &DRY_RUN),
        Relation::Conflicts(&FIRST, &BOUND),
        Relation::Conflicts(&FIRST, &STRICT),
        Relation::Conflicts(&FIRST, &KEEP_GOING),
        Relation::Conflicts(&FIRST, &PART),
        Relation::Conflicts(&FIRST, &MESSAGE),
        Relation::Conflicts(&FIRST, &COMMITS),
        Relation::Conflicts(&FIRST, &RECORD),
        // The tier after landing is a whole tier: no stage of it alone,
        // no test again, no first answer, no part of the effect stage.
        Relation::Conflicts(&AFTER_LANDING, &RECORD),
        Relation::Conflicts(&AFTER_LANDING, &FIRST),
        Relation::Conflicts(&AFTER_LANDING, &MESSAGE),
        Relation::Conflicts(&AFTER_LANDING, &COMMITS),
        Relation::Conflicts(&AFTER_LANDING, &PART),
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
            line: "cargo xtask test --first",
            says: "the change's first answer, before stage 2",
        },
        atomos_arguments::Example {
            line: "cargo xtask test --after-landing",
            says: "the tier after landing, as develop's runner runs it",
        },
        atomos_arguments::Example {
            line: "cargo xtask test clippy docbuild",
            says: "those stages alone",
        },
        atomos_arguments::Example {
            line: "cargo xtask test --message .git/COMMIT_EDITMSG commit",
            says: "the commit stage alone, on a message",
        },
    ],
    exits: RUN_EXITS,
    ..Command::named(
        "test",
        "Run stage 2, the feature tier, or a stage of the CI alone",
    )
};

/// `publish`: stage 3, the release tier.
pub static PUBLISH: Command = Command {
    description: "Stage 3, everything over the whole tree, the images booted. With -n the \
                  plan is said and nothing is run. The release's own steps -- its build, \
                  signature and publication -- follow it on the release's machines.",
    flags: &[
        &DRY_RUN,
        &BOUND,
        &STRICT,
        &KEEP_GOING,
        &PART,
        &MESSAGE,
        &COMMITS,
    ],
    operands: &[STAGES],
    examples: &[atomos_arguments::Example {
        line: "cargo xtask publish --part 1/2 effect",
        says: "part 1 of 2 of the effect stage, on one machine",
    }],
    exits: RUN_EXITS,
    reach: atomos_arguments::Reach::Beyond,
    ..Command::named(
        "publish",
        "Run stage 3, the release tier, or its stages named",
    )
};

/// `build coverage-gaps`: `ci/coverage-gaps.tsv` written from what the
/// coverage stage measured.
pub static BUILD_COVERAGE_GAPS: Command = Command {
    description: "Runs the coverage stage alone, in no tier, writes ci/coverage-gaps.tsv from \
                  what it measured, then holds the coverage to it: a person's command, never \
                  a gate's, as a gate never writes what it judges.",
    flags: &[&DRY_RUN, &STRICT],
    exits: RUN_EXITS,
    ..Command::named(
        "coverage-gaps",
        "Write the coverage gaps list from what is measured",
    )
};

/// `build`: each `build <what>` writes something generated from the tree.
pub static BUILD: Command = Command {
    commands: &[
        &crate::binding::BUILD_BINDING,
        &crate::manual::BUILD_CORPUS,
        &BUILD_COVERAGE_GAPS,
        &crate::derive::BUILD_DERIVED,
        &crate::manual::BUILD_DESKTOP,
        &crate::features::BUILD_FEATURES,
        &crate::generate::BUILD_GENERATED,
        &crate::bless::BUILD_GOLDEN,
        &crate::restructure::BUILD_BRANCH,
        &crate::restructure::BUILD_LAYOUT,
        &crate::manual::BUILD_MANUAL,
        &crate::manual::BUILD_ORACLES,
        &crate::partition::BUILD_PART_TIMES,
        &crate::release::BUILD_PROGRAMS,
        &crate::release::BUILD_RELEASE,
        &crate::manual::BUILD_SEEDS,
        &crate::manual::BUILD_SITE,
        &crate::manual::BUILD_SYSROOT,
        &crate::bench::BUILD_SYNTHETIC,
        &crate::unicode::BUILD_UNICODE,
        &crate::schedule::UNITS_BUILT,
    ],
    ..Command::named("build", "Write something generated from the tree")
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

/// `setup`: the host's tools installed and the repository's merge drivers
/// configured (decision 0200), where no command beneath is named.
pub static SETUP: Command = Command {
    description: "Configures the repository's merge drivers and installs what ci/tools.tsv \
                  lists for the stages named, or for every stage: sudo only for what needs \
                  root. The command beneath lays what a run on this host needs besides.",
    flags: &[&DRY_RUN, &FOR],
    commands: &[&crate::manual::SETUP_CORPUS],
    alone: true,
    examples: &[atomos_arguments::Example {
        line: "cargo xtask setup --for fuzz,mutation",
        says: "the tools of the fuzzing and mutation stages",
    }],
    exits: TASK_EXITS,
    reach: atomos_arguments::Reach::Beyond,
    ..Command::named(
        "setup",
        "Install every tool this host lacks, and the merge drivers",
    )
};

/// `format [FILE]...`: the lint stage's order written into the files the
/// change touches, or the files under those named, then rustfmt
/// (`atomos_ci::fix`).
pub static FORMAT: Command = Command {
    description: "Writes into the files the change touches against its base, or the files Git \
                  lists under those named, every order a rule of form holds -- derive order and \
                  import groups, a crate root's attributes, a manifest's sections and keys -- \
                  then runs rustfmt over each file it wrote, and writes the width table and the \
                  owner table's entries again. What it cannot move it says.",
    operands: &[Operand::new(
        Argument::new("FILE", Kind::Path).read_as::<String>(),
        Arity::Any,
        "a file or directory whose files are put in their form; the files the change touches \
         where none is named",
    )],
    exits: TASK_EXITS,
    ..Command::named("format", "Put files in the form the lint stage holds")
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

/// `evidence create`: a file written again with every secret withheld.
pub static EVIDENCE_CREATE: Command = Command {
    description: "Writes FILE to the file --output names as the one redaction of evidence \
                  reads it: what the secrets scan finds is withheld. Nothing is said where it \
                  was written; why not where it was not.",
    flags: &[&OUTPUT],
    operands: &[Operand::new(
        Argument::new("FILE", Kind::Path),
        Arity::One,
        "the file read, a log or another record of a run",
    )],
    relations: &[Relation::AtLeastOne(&[&OUTPUT])],
    examples: &[atomos_arguments::Example {
        line: "cargo xtask evidence create --output kept.log run/output.log",
        says: "the run's log, every secret withheld, in kept.log",
    }],
    exits: TASK_EXITS,
    ..Command::named("create", "Write a file again with every secret withheld")
};

/// The noun `evidence`.
pub static EVIDENCE: Command = Command {
    commands: &[&EVIDENCE_CREATE],
    ..Command::named("evidence", "What a run keeps for a person to read")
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

/// `--measurements`: the measurements stage's tests of one target, a
/// long name of its own: `build programs --measured` is a build for
/// measuring (CLI-035).
pub static MEASURED: Flag = Flag::long(
    "measurements",
    "the measurements stage's: the ignored of the module real_world and those the CI's list \
     names of the target",
);

/// `__gating`: the tests a stage runs of a test program.
pub static GATING: Command = Command {
    shown: false,
    flags: &[
        &IGNORED,
        &MEASURED,
        &crate::bless::PACKAGE,
        &crate::bless::TEST,
    ],
    operands: &[Operand::new(
        Argument::new("IGNORED", Kind::Path),
        Arity::One,
        "the program's listing of its ignored tests",
    )],
    relations: &[
        Relation::Conflicts(&IGNORED, &MEASURED),
        Relation::Requires(&MEASURED, &crate::bless::PACKAGE),
        Relation::Requires(&MEASURED, &crate::bless::TEST),
        Relation::Requires(&crate::bless::PACKAGE, &MEASURED),
        Relation::Requires(&crate::bless::TEST, &MEASURED),
    ],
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
            Argument::new("SUITE", Kind::Choice(&crate::suites::LISTED_CHOICES)),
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
/// settled.
pub static CONSERVATION: Command = Command {
    shown: false,
    operands: &[Operand::new(
        Argument::new("RUN", Kind::Path),
        Arity::One,
        "the coverage run's directory",
    )],
    exits: TASK_EXITS,
    ..Command::named(
        "__conservation",
        "Settle a coverage run's processes ended in a call",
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

/// `__workspaces`: where a user's QEMU tests' workspaces of this checkout
/// lie, which a script that copies a red run's evidence home asks.
pub static WORKSPACES: Command = Command {
    description: "Says the directory of the user's QEMU workspaces and, after a tab, the \
                  prefix of the names of this checkout's workspaces in it, as the test \
                  harness makes them.",
    shown: false,
    operands: &[Operand::new(
        Argument::new("USER", Kind::Text).read_as::<User>(),
        Arity::One,
        "the user, by the user's ID",
    )],
    exits: TASK_EXITS,
    ..Command::named(
        "__workspaces",
        "Say where a user's QEMU workspaces of this checkout lie",
    )
};

/// A user's ID, as the command line names it: digits alone, a number of 32
/// bits -- `str::parse` takes a sign, which no user ID is written with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct User(pub u32);

impl FromArgument for User {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        word.to_str()
            .filter(|text| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|text| text.parse::<u32>().ok())
            .map(Self)
            .ok_or_else(|| Unreadable::because("not a user ID, a number"))
    }
}

/// Every exit status of `cargo xtask`, each of one meaning (CLI-007).
static EXITS: &[&Exit] = &[
    &DONE,
    &FAILED,
    &PARTLY,
    &USAGE,
    &FOUND,
    &crate::continuous::NOTHING_TO_DO,
    &crate::hardware::compare::MIXED_EXIT,
    &crate::hardware::compare::UNREAD_EXIT,
    &AGAIN,
    &crate::after_landing::CUT,
    &LEFT_RUNNING,
    &UNSTARTED,
    &crate::control_groups::UNRUN_EXIT,
    &HANGUP,
    &INTERRUPTED,
    &TERMINATED,
];

/// The root: `cargo xtask`, with every command beneath it -- the verbs
/// first, then the nouns, then the hidden commands, each part by name.
pub static ROOT: Command = Command {
    description: "Every task of the atomos repository's own, acting on the repository found \
                  upward from the working directory: its pipeline, its generated files, its \
                  host's tools, its release and its harnesses.",
    flags: &[&VERBOSE, &JSON],
    commands: &[
        &BUILD,
        &DOCTOR,
        &FORMAT,
        &PUBLISH,
        &SETUP,
        &TEST,
        &VALIDATE,
        &crate::frametrace::ANIMATION,
        &crate::base::BASE,
        &crate::bench::BUDGET,
        &crate::continuous::CAMPAIGN,
        &crate::manual::COMPLIANCE,
        &crate::adopted::COMPONENT,
        &crate::hardware::headless::NOUN,
        &crate::manual::CORPUS,
        &crate::judging::DEADLINE,
        &EVIDENCE,
        &crate::fold::FOLD,
        &crate::frametrace::FRAME,
        &crate::judging::HISTORY_NOUN,
        &crate::manual::INTRUSION_RULES,
        &crate::landing::LANDING,
        &crate::frametrace::LATENCY,
        &crate::restructure::LAYOUT,
        &crate::hardware::MACHINE,
        &crate::manual::MANUAL,
        &crate::manual::ORACLE,
        &crate::manual::PROTOCOL,
        &crate::release::RELEASE,
        &crate::partition::RUN,
        &crate::manual::RUST_RELEASE,
        &crate::bench::SCENARIO,
        &crate::schedule::SCHEDULE,
        &crate::manual::SITE,
        &STAGE,
        &SUITE,
        &crate::manual::SYSROOT,
        &crate::frametrace::TRACE,
        &crate::hardware::compare::TREND,
        &crate::admission::ACCEPTANCE,
        &crate::adopted::ADOPTED,
        &crate::affected::AFFECTED,
        &crate::after_landing::AFTER_LANDING,
        &crate::after_landing::BISECT_TEST,
        &crate::claims::NOUN,
        &CONSERVATION,
        &crate::continuous::CONTINUOUS,
        &crate::control_groups::CONTROL_GROUPS,
        &crate::pdf_corpus::PDF_CORPUS,
        &crate::coverage::COVERAGE,
        &crate::judging::DEADLINES,
        &crate::flakes::FLAKES,
        &GATING,
        &crate::manual::GENERATE,
        &JOB,
        &crate::machine_tests::MACHINE_TESTS,
        &crate::continuous::MUTATION,
        &crate::partition::PARTS,
        &crate::programs::PROGRAMS,
        &crate::coverage::PROPERTIES,
        &crate::recipes::RECIPES,
        &crate::release::RELEASE_INTERNAL,
        &crate::manual::SANDBOX,
        &crate::schedule::RUNS_RECORDED,
        &SHARES,
        &SUITES,
        &crate::verdict::VERDICT,
        &WORKSPACES,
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
    exits: EXITS,
    ..Command::named(NAME, "Run the atomos repository's own tasks")
};

/// `cargo xtask`'s command line: its tree, its usage status and every exit
/// status it gives.
pub static PROGRAM: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: EXITS,
};

#[cfg(test)]
mod tests {
    use super::{PROGRAM, choices};

    /// Verifies: M3.221, a choice's words, a list's words in its order (the
    /// coordinator's design change of 2026-12-27). Technique: boundary --
    /// no word, one, several. Oracle: specification (each word of the list
    /// a choice of that one word, in the list's order).
    #[test]
    fn a_list_s_words_are_a_choice_word_for_word_in_its_order() {
        static NONE: [&str; 0] = [];
        static ONE: [&str; 1] = ["office-cold"];
        static SEVERAL: [&str; 3] = ["V5", "V6", "V11"];
        assert_eq!(choices(&NONE), [] as [&[&str]; 0]);
        assert_eq!(choices(&ONE), [&["office-cold"][..]]);
        assert_eq!(choices(&SEVERAL), [&["V5"][..], &["V6"][..], &["V11"][..]]);
    }

    /// Verifies: M3.221, the tree is whole. Technique: the reader's own
    /// checks of a tree. Oracle: atomos-arguments' `faults`.
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(atomos_arguments::faults(&PROGRAM), Vec::<String>::new());
    }
}

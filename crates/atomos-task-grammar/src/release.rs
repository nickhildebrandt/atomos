// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask release`, `build release`, `build programs`
//! and `__release`: a release built once and signed as that one build,
//! declared for the tree; and of `__store`, the tests' store of built
//! programs on a build host; the driver runs them (`atomos_ci::release`).

use atomos_arguments::{Argument, Arity, Command, Example, Exit, Flag, Kind, Operand, Relation};
use atomos_programs::built_by;

use crate::grammar::{
    DONE, DRY_RUN, FAILED, FOUND, HANGUP, INTERRUPTED, INTO, PARTLY, TASK_EXITS, TERMINATED, USAGE,
};

/// `--environment`: the surroundings a build runs in.
pub static ENVIRONMENT: Flag = Flag::long(
    "environment",
    "the surroundings the build runs in: reference, the release VM's own, or changed, a rebuild's",
)
.takes(Argument::new("ENVIRONMENT", Kind::Choice(&ENVIRONMENTS)))
.default("reference");

/// `--tested-by`: the stage-3 run that tested what the release VM packages.
pub static TESTED_BY: Flag = Flag::long(
    "tested-by",
    "the stage-3 run that tested what the release VM packages, named as a file is (reference alone)",
)
.takes(Argument::new("RUN", Kind::Text).read_as::<String>());

/// `--evidence`: where `diffoscope`'s report on two builds is kept.
pub static EVIDENCE: Flag = Flag::long(
    "evidence",
    "keep diffoscope's report on the first artefact that differs in DIRECTORY",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// `--keys`: the directory of the release key's public half.
pub static KEYS: Flag = Flag::long(
    "keys",
    "the directory of the release key's public half (the repository's docs/ where not named)",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// What a build exits with: a signal to it ends it with `128 + n`.
pub static BUILD_EXITS: &[&Exit] = &[&DONE, &FAILED, &USAGE, &HANGUP, &INTERRUPTED, &TERMINATED];

/// `build release`: a release of a commit built once, listed and attested.
pub static BUILD_RELEASE: Command = Command {
    description: "In the reference surroundings, the release VM's: the programs stage 3 tested \
                  packaged in stage 3's own checkout, compiling nothing, the stage-3 run named \
                  by --tested-by. In the changed ones: the commit compiled anew alone, to show \
                  that builds are repeatable, naming no run. The build is kept in a directory \
                  of the commit's own beneath --into's; a commit built already is not built \
                  again. With -n the commit is named and each step said, none taken.",
    flags: &[&DRY_RUN, &ENVIRONMENT, &TESTED_BY, &INTO],
    operands: &[Operand::new(
        Argument::new("COMMIT", Kind::Text).read_as::<String>(),
        Arity::One,
        "the commit built, as Git names it",
    )],
    relations: &[Relation::AtLeastOne(&[&INTO])],
    examples: &[
        Example {
            line: "cargo xtask build release --tested-by 2026-12-27-01 --into ~/.local/state/atomos-release/builds develop",
            says: "the release VM's build of develop, tested by that stage-3 run",
        },
        Example {
            line: "cargo xtask build release --environment changed --into /srv/rebuilds develop",
            says: "a rebuild of develop, in surroundings changed on purpose",
        },
    ],
    exits: BUILD_EXITS,
    reach: atomos_arguments::Reach::Beyond,
    ..Command::named(
        "release",
        "Build a release of a commit once, listed and attested",
    )
};

/// `release verify`: two builds of a commit compared byte for byte.
pub static VERIFY: Command = Command {
    description: "Two builds' directories compared byte for byte, from the one to the other, \
                  the first artefact that differs named: a test of repeatability, scheduled by \
                  no job.",
    flags: &[&EVIDENCE],
    operands: &[
        Operand::new(
            Argument::new("FROM", Kind::Path),
            Arity::One,
            "the build's directory compared from",
        ),
        Operand::new(
            Argument::new("TO", Kind::Path),
            Arity::One,
            "the build's directory compared to",
        ),
    ],
    examples: &[Example {
        line: "cargo xtask release verify --evidence /srv/evidence builds/one builds/other",
        says: "two builds compared, diffoscope's report kept where they differ",
    }],
    exits: TASK_EXITS,
    ..Command::named("verify", "Compare two builds of a commit byte for byte")
};

/// The noun `release`.
pub static RELEASE: Command = Command {
    description: "A release is built once and signed as that one build (decision 0115 as \
                  amended on 2026-12-24): cargo xtask build release builds it, and its \
                  signature is the release's machines' own step.",
    commands: &[&VERIFY],
    ..Command::named("release", "A release built once and signed as that build")
};

/// What the lane exits with: 4 where the request waits for its answer,
/// which the owner carries from his signing computer.
pub static REQUEST_EXITS: &[&Exit] = &[&DONE, &FAILED, &PARTLY, &USAGE, &FOUND];

/// `__release request`: the lane on the publishing builder.
pub static REQUEST: Command = Command {
    description: "The release build checked and held to the publication's precondition, \
                  its request written into OUTBOX for the owner to carry to his signing \
                  computer, where atomos-release-signer answers it; run again, the answer \
                  he carried back verified and the signed release laid out whole beside it, \
                  to be copied to ordinary web space as it is. Status 2: attested and held; \
                  4: asked, and not answered yet.",
    flags: &[&KEYS],
    operands: &[
        Operand::new(
            Argument::new("REVISION", Kind::Text).read_as::<String>(),
            Arity::One,
            "the commit the release build is of",
        ),
        Operand::new(
            Argument::new("BUILD", Kind::Path),
            Arity::One,
            "the release build's directory",
        ),
        Operand::new(
            Argument::new("OUTBOX", Kind::Path),
            Arity::One,
            "the directory the request is written to and its answer carried back into",
        ),
    ],
    exits: REQUEST_EXITS,
    ..Command::named(
        "request",
        "Ask the owner to sign the release build, and lay out what he signed",
    )
};

/// `__release`: the release's steps its machines' units start.
pub static RELEASE_INTERNAL: Command = Command {
    shown: false,
    commands: &[&REQUEST],
    ..Command::named(
        "__release",
        "Do the release's steps its machines' units start",
    )
};

/// `__store key`: the key of the checkout's part, as the tests' store
/// names an entry by it.
pub static STORE_KEY: Command = Command {
    flags: &[&built_by::TESTED],
    exits: TASK_EXITS,
    ..Command::named("key", "Say the tests' store's key of the checkout's part")
};

/// `__store write`: the entry of the checkout's part built and written, as
/// the builder's unit runs the commit's own driver.
pub static STORE_WRITE: Command = Command {
    flags: &[&built_by::TESTED, &INTO],
    relations: &[Relation::AtLeastOne(&[&INTO])],
    exits: TASK_EXITS,
    ..Command::named(
        "write",
        "Build the checkout's part and write its entry into an empty directory",
    )
};

/// `__store run`: one request on the socket the store's unit was started
/// for.
pub static STORE_RUN: Command = Command {
    exits: TASK_EXITS,
    ..Command::named("run", "Serve one request of the tests' store, as its unit")
};

/// `__store build`: one build the store's unit asks, on the socket the
/// builder's unit was started for.
pub static STORE_BUILD: Command = Command {
    exits: TASK_EXITS,
    ..Command::named(
        "build",
        "Build one commit the tests' store asks for, as the builder's unit",
    )
};

/// `__store verify`: whether the store and its entries are its account's
/// alone, and the account that runs it can write none of them.
pub static STORE_VERIFY: Command = Command {
    exits: TASK_EXITS,
    ..Command::named(
        "verify",
        "Name every place of the tests' store not its account's alone",
    )
};

/// `__store`: the tests' store of built programs on a build host, asked by
/// its units and by the builder's run of a commit's own driver
/// (`atomos_ci::release::store`).
pub static STORE: Command = Command {
    shown: false,
    commands: &[
        &STORE_KEY,
        &STORE_WRITE,
        &STORE_RUN,
        &STORE_BUILD,
        &STORE_VERIFY,
    ],
    ..Command::named(
        "__store",
        "Do the tests' store's steps its units and builds start",
    )
};

/// `build programs`: every program a release carries, built the one way.
/// Its flags are [`built_by`]'s, declared once for the driver and for the
/// README's test, which reads every such command by them.
pub static BUILD_PROGRAMS: Command = Command {
    description: "Every program a release carries, the release set, built in the checkout \
                  the one way the effect stage, the release step, the README and every hint \
                  build them (decision 0318): one cargo build a profile, the revision stated, \
                  the paths of the machine written as neutral ones, the atomos Desktop's \
                  tree gathered and the atomos Manual built beside them. No --list: the \
                  release's shell steps read the set's file.",
    flags: &built_by::FLAGS,
    examples: &[
        Example {
            line: "cargo xtask build programs",
            says: "the release set, built as a release ships it",
        },
        Example {
            line: "cargo xtask build programs --unchanged",
            says: "the release set again, failing where anything is compiled anew",
        },
    ],
    exits: BUILD_EXITS,
    ..Command::named(
        "programs",
        "Build every program a release carries, the one way",
    )
};

/// The surroundings `--environment` names a build's by, in the order of
/// the driver's `Environment`, which a test of its holds: the release VM's
/// own, or changed on purpose, a rebuild's.
pub const ENVIRONMENTS: [&[&str]; 2] = [&["reference"], &["changed"]];

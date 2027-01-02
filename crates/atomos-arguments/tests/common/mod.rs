// SPDX-License-Identifier: MIT OR Apache-2.0

//! A tree of every kind of command, flag and operand the model declares,
//! each once: the tree the goldens, the shells' scripts, the properties and
//! the budget read. Its words are `atomos`'s where `atomos` has the thing
//! (`install`, `--settings`, `--yes[=NAME]`), so that what is proved here
//! is what 25-climove moves `atomos` onto.

#![allow(
    dead_code,
    reason = "each test target uses the part of the tree its tests read"
)]

use std::ffi::OsString;

use atomos_arguments::{
    Argument, Arity, Command, Example, Exit, Flag, Group, Kind, Operand, Order, Program, Relation,
    Tier,
};
use atomos_error::{Page, Reference};

/// `-v, --verbose`: a global switch, what it rests on beside it.
pub(crate) static VERBOSE: Flag = Flag::long("verbose", "say everything, between the steps")
    .short(b'v')
    .global()
    .sourced(&[Reference::decision(28)]);

/// `--yes[=NAME]`: global, an argument in its word only, taken only whole,
/// its whole text on the root's page alone.
pub(crate) static YES: Flag = Flag::long("yes", "nobody is there: every confirmation given")
    .may_take(Argument::of(Kind::Name("device")))
    .global()
    .whole()
    .described(
        "Every question a command would ask a person is answered as its default answers it; \
         where none can be, the command ends and says why.",
    );

/// `--json`: a global switch with a long name alone.
pub(crate) static JSON: Flag = Flag::long("json", "the answer as one JSON document").global();

/// `-s, --settings=FILE`: a path.
pub(crate) static SETTINGS: Flag = Flag::long("settings", "the machine's settings file")
    .short(b's')
    .takes(Argument::of(Kind::File));

/// `--format=FORMAT`: a choice with a synonym.
pub(crate) static FORMAT: Flag =
    Flag::long("format", "how the answer is written").takes(Argument::new(
        "FORMAT",
        Kind::Choice(&[&["text"], &["json", "javascript"]]),
    ));

/// `--cache-size=SIZE`: a size as `atomos` reads one, written out with its
/// unit, a variable and a default.
pub(crate) static CACHE_SIZE: Flag = Flag::long(
    "cache-size",
    "how much the cache may hold, a size such as 80GiB",
)
.takes(Argument::of(Kind::Size))
.variable("ATOMOS_CACHE_SIZE")
.default("80GiB");

/// `--programs=DIRECTORY`: a development option.
pub(crate) static PROGRAMS: Flag = Flag::long("programs", "where the image programs are")
    .takes(Argument::of(Kind::Directory))
    .development();

/// `--right=RIGHT`: repeated, each adding to a list.
pub(crate) static RIGHT: Flag = Flag::long("right", "a right the administrator is given")
    .takes(Argument::new(
        "RIGHT",
        Kind::Choice(&[&["build"], &["publish"], &["approve"]]),
    ))
    .repeated();

/// `--beside`: a switch that conflicts with `--disk`.
pub(crate) static BESIDE: Flag = Flag::long("beside", "install beside another system");

/// `--disk=PATH`: conflicts with `--beside`.
pub(crate) static DISK: Flag =
    Flag::long("disk", "the disk to write").takes(Argument::of(Kind::Path));

/// `-c[NUMBER]`: a letter alone, an argument in its word only.
pub(crate) static LEVEL: Flag =
    Flag::letter(b'c', "compress, at the level NUMBER").may_take(Argument::of(Kind::Number));

/// `--mail=TEXT`: one of two of which one must be given.
pub(crate) static MAIL: Flag =
    Flag::long("mail", "the administrator's mail address").takes(Argument::of(Kind::Text));

/// `--key=FILE`: the other.
pub(crate) static KEY: Flag =
    Flag::long("key", "the administrator's public key").takes(Argument::of(Kind::File));

/// The groups of the root's commands.
pub(crate) static MACHINES: Group = Group::new("Machines");
/// The second group.
pub(crate) static PEOPLE: Group = Group::new("People and commands");

/// Exit 0.
pub(crate) static DONE: Exit = Exit {
    status: 0,
    meaning: "if what was asked is done",
};

/// Exit 1.
pub(crate) static FAILED: Exit = Exit {
    status: 1,
    meaning: "if it could not be done",
};

/// Exit 2.
pub(crate) static USAGE: Exit = Exit {
    status: 2,
    meaning: "if the command line is wrong",
};

/// `install [CONFIG] MACHINE`.
pub(crate) static INSTALL: Command = Command {
    description: "Writes the machine's image onto the disks its settings name, after checking them all.",
    flags: &[
        &SETTINGS,
        &FORMAT,
        &CACHE_SIZE,
        &PROGRAMS,
        &BESIDE,
        &DISK,
        &LEVEL,
    ],
    operands: &[
        Operand::new(
            Argument::new("CONFIG", Kind::Path),
            Arity::Optional,
            "the project's file",
        ),
        Operand::new(
            Argument::new("MACHINE", Kind::Name("machine")),
            Arity::One,
            "the machine",
        ),
    ],
    relations: &[Relation::Conflicts(&BESIDE, &DISK)],
    examples: &[Example {
        line: "atomos install --settings router.yaml router",
        says: "Install the machine router with the settings the installer wrote",
    }],
    exits: &[&DONE, &FAILED, &USAGE],
    group: Some(&MACHINES),
    source: &[Reference::decision(133), Reference::question(422)],
    tier: Some(Tier::Named {
        by: &YES,
        kind: Kind::Name("machine"),
    }),
    see: &[Page::new("concepts/installing.md", "Installing a machine")],
    address: Some("https://atomos.example/reference/commands/atomos-install.html"),
    ..Command::named("install", "Install a machine onto its disks")
};

/// `admin add NAME... --right=RIGHT...`.
pub(crate) static ADD: Command = Command {
    flags: &[&RIGHT, &MAIL, &KEY],
    operands: &[Operand::new(
        Argument::new("NAME", Kind::Text),
        Arity::Some,
        "the administrators",
    )],
    relations: &[
        Relation::AtLeastOne(&[&MAIL, &KEY]),
        Relation::Requires(&RIGHT, &MAIL),
    ],
    examples: &[Example {
        line: "atomos admin add ada --mail ada@example.org --right build",
        says: "Add ada, who may build",
    }],
    exits: &[&DONE, &USAGE],
    ..Command::named("add", "Add an administrator")
};

/// `admin list`.
pub(crate) static LIST: Command = Command {
    exits: &[&DONE, &USAGE],
    ..Command::named("list", "List the administrators")
};

/// `admin`: a noun with commands beneath.
pub(crate) static ADMIN: Command = Command {
    commands: &[&ADD, &LIST],
    group: Some(&PEOPLE),
    ..Command::named("admin", "The project's administrators")
};

/// `run [WORD]...`, read in POSIX's order.
pub(crate) static RUN: Command = Command {
    order: Order::RequireOrder,
    operands: &[Operand::new(
        Argument::new("WORD", Kind::Text),
        Arity::Any,
        "the command and its words",
    )],
    exits: &[&DONE, &FAILED, &USAGE],
    group: Some(&PEOPLE),
    ..Command::named("run", "Run a command in the sandbox")
};

/// The root.
pub(crate) static ROOT: Command = Command {
    flags: &[&VERBOSE, &YES, &JSON],
    commands: &[&INSTALL, &ADMIN, &RUN, &atomos_arguments::COMPLETE],
    exits: &[&DONE, &FAILED, &USAGE],
    ..Command::named("atomos", "Build, test and install machines")
};

/// The program: its usage status 2, as CLI-050's.
pub(crate) static PROGRAM: Program = Program {
    root: &ROOT,
    usage: 2,
    exits: &[&DONE, &FAILED, &USAGE],
};

/// Words as a program is given them.
pub(crate) fn words(words: &[&str]) -> Vec<OsString> {
    words.iter().map(OsString::from).collect()
}

/// A word quoted for a POSIX shell, zsh and fish alike, as `getopt(1)`
/// quotes it for a shell of bash's kind: in single quotes, an apostrophe
/// written `'\''`.
pub(crate) fn quoted(word: &[u8]) -> Vec<u8> {
    let mut text = b"'".to_vec();
    for byte in word {
        if *byte == b'\'' {
            text.extend_from_slice(b"'\\''");
        } else {
            text.push(*byte);
        }
    }
    text.push(b'\'');
    text
}

// SPDX-License-Identifier: Apache-2.0

//! A command line, as every atomos program reads its words (decision 0071
//! as amended 2026-12-24; §7: every parser boundary): glibc's getopt_long
//! beneath a command tree, level by level, with the arguments' checks, the
//! operands' places and the flags' relations; and, of the same words, the
//! completion's answer, the help of a command asked for and the report of
//! a refusal.
//!
//! Verifies: REQ-ARG-13. The reader answers or refuses, never panics, and
//! stops; a refusal reports one line or more, the program's name first, and
//! its status is the tree's usage status; the nearest names a refusal holds
//! are names of the tree. A help asked for is one document, written for a
//! terminal and as Markdown. The input is the words, each ended by a zero
//! byte; a first byte of 1 sets `POSIXLY_CORRECT`. A seed is a command line
//! of each command, with a refusal among them.
//!
//! Checksums: none.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt as _;
use std::time::Duration;

use atomos_arguments::{
    Argument, Arity, Asked, COMPLETE, Command, Environment, Exit, Flag, Group, Kind, Operand,
    Order, Pair, Program, Relation, Tier, answer, document, faults, help, manual, read, surface,
};
use atomos_error::{Page, Reference};

static VERBOSE: Flag = Flag::long("verbose", "say everything")
    .short(b'v')
    .described("Each step is said as it is taken.\n\nAnd each answer.")
    .sourced(&[Reference::decision(71)])
    .global();
static YES: Flag = Flag::long("yes", "confirm everything")
    .may_take(Argument::of(Kind::Name("device")))
    .whole()
    .global();
static VERSE: Flag = Flag::long("verse", "a neighbour of --verbose");
static FORMAT: Flag = Flag::long("format", "how the answer is written")
    .short(b'f')
    .takes(Argument::new(
        "FORMAT",
        Kind::Choice(&[&["text"], &["json", "javascript"]]),
    ));
static SIZE: Flag = Flag::long("size", "how much")
    .takes(Argument::of(Kind::Count))
    .variable("ATOMOS_SIZE")
    .default("4096");
static SETTINGS: Flag = Flag::long("settings", "the settings")
    .short(b's')
    .takes(Argument::of(Kind::File));
static PROGRAMS: Flag = Flag::long("programs", "the programs")
    .takes(Argument::of(Kind::Directory))
    .development();
static RIGHT: Flag = Flag::long("right", "a right")
    .takes(Argument::new(
        "RIGHT",
        Kind::Choice(&[&["build"], &["publish"]]),
    ))
    .repeated();
static LEVEL: Flag = Flag::letter(b'c', "compress").may_take(Argument::of(Kind::Number));
static BESIDE: Flag = Flag::long("beside", "beside another system");
static DISK: Flag = Flag::long("disk", "the disk").takes(Argument::of(Kind::Path));
static MAIL: Flag = Flag::long("mail", "a mail address").takes(Argument::of(Kind::Text));
static KEY: Flag = Flag::long("key", "a key").takes(Argument::of(Kind::File));
static WITHIN: Flag =
    Flag::long("within", "how long it may take").takes(Argument::read::<Duration>());
static KEPT: Pair = Pair::new(Kind::Name("journal"), b'=', Kind::Duration, "NAME=DURATION");
static KEEP: Flag = Flag::long("keep", "a journal kept for a time")
    .takes(Argument::of(Kind::Pair(&KEPT)))
    .repeated();

static MACHINES: Group = Group::new("Machines");
static PEOPLE: Group = Group::new("People");

static DONE: Exit = Exit {
    status: 0,
    meaning: "if OK",
};
static USAGE: Exit = Exit {
    status: 2,
    meaning: "if the command line is wrong",
};

static INSTALL: Command = Command {
    flags: &[
        &VERSE, &FORMAT, &SIZE, &SETTINGS, &PROGRAMS, &LEVEL, &BESIDE, &DISK, &WITHIN, &KEEP,
    ],
    operands: &[
        Operand::new(
            Argument::new("CONFIG", Kind::Path),
            Arity::Optional,
            "the project",
        ),
        Operand::new(
            Argument::new("MACHINE", Kind::Name("machine")),
            Arity::One,
            "the machine",
        ),
    ],
    relations: &[Relation::Conflicts(&BESIDE, &DISK)],
    group: Some(&MACHINES),
    source: &[Reference::decision(57), Reference::requirement("ARG", 9)],
    tier: Some(Tier::Named {
        by: &YES,
        kind: Kind::Name("device"),
    }),
    see: &[Page::new("guides/install.md", "Installing a machine")],
    address: Some("https://atomos.invalid/manual/commands/install.html"),
    ..Command::named("install", "Install a machine")
};
static ADD: Command = Command {
    flags: &[&RIGHT, &MAIL, &KEY],
    operands: &[Operand::new(
        Argument::new("NAME", Kind::Text),
        Arity::Some,
        "the names",
    )],
    relations: &[
        Relation::AtLeastOne(&[&MAIL, &KEY]),
        Relation::Requires(&RIGHT, &MAIL),
    ],
    ..Command::named("add", "Add an administrator")
};
static ADMIN: Command = Command {
    commands: &[&ADD],
    group: Some(&PEOPLE),
    ..Command::named("admin", "The administrators")
};
static RUN: Command = Command {
    operands: &[Operand::new(
        Argument::new("WORD", Kind::Text),
        Arity::Any,
        "the command",
    )],
    order: Order::RequireOrder,
    group: Some(&PEOPLE),
    ..Command::named("run", "Run a command")
};
static ROOT: Command = Command {
    flags: &[&VERBOSE, &YES],
    commands: &[&INSTALL, &ADMIN, &RUN, &COMPLETE],
    exits: &[&DONE, &USAGE],
    ..Command::named("atomos", "Build machines")
};
static PROGRAM: Program = Program {
    root: &ROOT,
    usage: 2,
    exits: &[&DONE, &USAGE],
};

fn exercise(data: &[u8]) {
    let (posixly_correct, data) = match data.split_first() {
        Some((1, rest)) => (true, rest),
        _ => (false, data),
    };
    let words: Vec<OsString> = data
        .split(|byte| *byte == 0)
        .take(64)
        .map(|word| OsStr::from_bytes(word).to_owned())
        .collect();
    let mut environment = Environment {
        posixly_correct,
        ..Environment::default()
    };
    if words.len() % 3 == 0 {
        environment
            .variables
            .insert("ATOMOS_SIZE".to_owned(), OsString::from("512"));
    }
    match read(&PROGRAM, &words, &environment) {
        Ok(Asked::Help(path)) => {
            assert!(
                !help(&PROGRAM, &path).is_empty(),
                "a help that says nothing"
            );
            assert!(
                !manual(&document(&PROGRAM, &path)).is_empty(),
                "a manual page that says nothing"
            );
        }
        Ok(Asked::Run(invocation)) => {
            let _ = invocation.value::<u64>(&SIZE);
            let _ = invocation.value::<Duration>(&WITHIN);
            let _ = invocation.operand::<OsString>(0);
        }
        Ok(Asked::Version) => {}
        Err(error) => {
            assert_eq!(error.status, PROGRAM.usage, "a refusal's status");
            assert!(
                error.nearest().iter().all(|name| named(&ROOT, name)),
                "a nearest name the tree does not hold: {:?}",
                error.nearest()
            );
            let report = error.report(OsStr::new("atomos"));
            assert!(
                report.starts_with(b"atomos: "),
                "a report without the program's name"
            );
            assert!(report.ends_with(b"\n"), "a report cut short");
        }
    }
    let _ = answer(&PROGRAM, &words, &environment).written();
}

/// Whether `name` is a long option or a command word of `command` or of
/// a command beneath it.
fn named(command: &Command, name: &str) -> bool {
    command.flags.iter().any(|flag| flag.long == Some(name))
        || ["help", "version"].contains(&name)
        || command
            .commands
            .iter()
            .any(|beneath| beneath.name == name || named(beneath, name))
}

/// The tree the target reads with is one the reader takes.
fn checked() {
    let faults = faults(&PROGRAM);
    assert!(faults.is_empty(), "{faults:?}");
    assert!(!surface(&PROGRAM).is_empty(), "a surface that says nothing");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1), the
/// tree checked once before the first.
fn main() {
    atomos_fuzz::run_with(checked, |_, data| exercise(data));
}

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
//! its status is the tree's usage status. The input is the words, each
//! ended by a zero byte; a first byte of 1 sets `POSIXLY_CORRECT`. A seed is
//! a command line of each command, with a refusal among them.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt as _;

use atomos_arguments::{
    Argument, Arity, Asked, COMPLETE, Command, Environment, Exit, Flag, Kind, Operand, Order,
    Program, Relation, answer, faults, help, read, surface,
};

static VERBOSE: Flag = Flag::long("verbose", "say everything").short(b'v').global();
static YES: Flag = Flag::long("yes", "confirm everything")
    .may_take(Argument::new("NAME", Kind::Name("device")))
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
    .takes(Argument::new("SIZE", Kind::Number))
    .variable("ATOMOS_SIZE")
    .default("4096");
static SETTINGS: Flag = Flag::long("settings", "the settings")
    .short(b's')
    .takes(Argument::new("FILE", Kind::Path));
static PROGRAMS: Flag = Flag::long("programs", "the programs")
    .takes(Argument::new("DIRECTORY", Kind::Path))
    .development();
static RIGHT: Flag = Flag::long("right", "a right")
    .takes(Argument::new(
        "RIGHT",
        Kind::Choice(&[&["build"], &["publish"]]),
    ))
    .repeated();
static LEVEL: Flag = Flag::letter(b'c', "compress").may_take(Argument::new("LEVEL", Kind::Number));
static BESIDE: Flag = Flag::long("beside", "beside another system");
static DISK: Flag = Flag::long("disk", "the disk").takes(Argument::new("DISK", Kind::Path));
static MAIL: Flag = Flag::long("mail", "a mail address").takes(Argument::new("MAIL", Kind::Text));
static KEY: Flag = Flag::long("key", "a key").takes(Argument::new("KEY", Kind::Path));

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
        &VERSE, &FORMAT, &SIZE, &SETTINGS, &PROGRAMS, &LEVEL, &BESIDE, &DISK,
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
    ..Command::named("admin", "The administrators")
};
static RUN: Command = Command {
    operands: &[Operand::new(
        Argument::new("WORD", Kind::Text),
        Arity::Any,
        "the command",
    )],
    order: Order::RequireOrder,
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
        }
        Ok(Asked::Run(invocation)) => {
            let _ = invocation.value::<u64>(&SIZE);
            let _ = invocation.operand::<OsString>(0);
        }
        Ok(Asked::Version) => {}
        Err(error) => {
            assert_eq!(error.status, PROGRAM.usage, "a refusal's status");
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

/// The tree the target reads with is one the reader takes.
fn checked() {
    let faults = faults(&PROGRAM);
    assert!(faults.is_empty(), "{faults:?}");
    assert!(!surface(&PROGRAM).is_empty(), "a surface that says nothing");
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    checked();
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    checked();
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_command_line: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

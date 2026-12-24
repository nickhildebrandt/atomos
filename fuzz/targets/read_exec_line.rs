// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-SEC-19, REQ-SEC-21. Technique: property. Oracle: invariant.
//! A desktop entry's `Exec` command line, read by the one tokenizer of the
//! Desktop Entry Specification's quoting and field codes,
//! `atomos-desktop-entry` (decision 0342), which atomos's launcher starts
//! an entry by and a development environment's export prefixes (§7: every
//! parser boundary). Any package's entry, and any program's a person runs,
//! writes one. What is checked:
//!
//! - the reading ends in a command or an error, never in a panic;
//! - a command read is written as one that reads back to its arguments,
//!   its program first, a text without `=`;
//! - prefixed, it gains its prefix and nothing else;
//! - expanded for a launch, it is one launch, each argument its own texts
//!   with each code filled in whole -- a file never split, never joined to
//!   another argument -- and `%i` the two arguments it stands for.

use std::ffi::OsString;
use std::path::Path;

use atomos_desktop_entry::exec::{self, Code, Launch, Part, Target};

/// One run: the bytes as the value of an `Exec` key, a string.
fn exercise(data: &[u8]) {
    let Ok(line) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(command) = exec::read(line) else {
        return;
    };
    assert!(!command.program().contains('='), "a program holds no `=`");
    assert_eq!(
        exec::read(&command.to_string()).as_ref(),
        Ok(&command),
        "a command written reads back"
    );
    let prefix = ["/usr/bin/atomos-environment", "run", "a b", ""];
    let prefixed = command.prefixed(&prefix).expect("a prefix of words");
    // The prefix's first word the program, its others and the program
    // before the command's own arguments, which follow unchanged.
    assert_eq!(
        prefixed.program(),
        prefix[0],
        "the prefix's first word runs"
    );
    assert_eq!(
        prefixed.arguments()[prefix.len()..],
        *command.arguments(),
        "a prefixed command gains its prefix and nothing else"
    );
    let path = "/home/p/a b;$(c)";
    let url = "file:///home/p/a%20b;$(c)";
    let target = Target {
        url,
        path: Some(Path::new(path)),
    };
    let targets = if command.takes().is_some() {
        vec![target]
    } else {
        Vec::new()
    };
    let launch = Launch {
        targets: &targets,
        icon: Some("i"),
        name: "N",
        location: Some("/l"),
    };
    let invocations = command.invocations(&launch).expect("a launch it takes");
    let mut expected: Vec<OsString> = vec![command.program().into()];
    for argument in command.arguments() {
        if argument.parts() == [Part::Code(Code::Icon)] {
            expected.extend(["--icon".into(), "i".into()]);
            continue;
        }
        let mut text = OsString::new();
        for part in argument.parts() {
            match part {
                Part::Text(written) => text.push(written),
                Part::Code(Code::File | Code::Files) => text.push(path),
                Part::Code(Code::Url | Code::Urls) => text.push(url),
                Part::Code(Code::Name) => text.push("N"),
                Part::Code(Code::Location) => text.push("/l"),
                Part::Code(Code::Icon) => unreachable!("%i stands only as an argument of its own"),
            }
        }
        expected.push(text);
    }
    assert_eq!(
        invocations,
        [expected],
        "one launch, each code filled whole in its place, never split"
    );
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_exec_line: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

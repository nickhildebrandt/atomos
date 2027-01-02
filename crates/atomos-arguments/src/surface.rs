// SPDX-License-Identifier: MIT OR Apache-2.0

//! The surface (decision 0285, CLI-095): every command, operand and flag of
//! a program's tree with its form, one line each, written from the tree
//! itself -- the golden surface file a review reads as the change to the
//! command line, and what the familiar table's parse check and the web
//! reference read.
//!
//! A command is its path, `hidden` after it where people do not see it,
//! `alone` where it runs with no command beneath it named, `beyond` where
//! it acts beyond its project,
//! `posix-order` where its options end at its first operand,
//! `permutes-always` where they mix with its operands whatever
//! `POSIXLY_CORRECT` says, then the exit
//! statuses it gives. Beneath it, indented, the group it is listed in and
//! the tier it is confirmed by, where it has them, its operands --
//! `NAME`, `[NAME]`, `[NAME]...`, `NAME...` and the kind -- and its flags:
//! `-s, --long=NAME`, `[=NAME]` for an argument in its word only, the kind,
//! `...` where each one given adds to a list, then the words that say the
//! rest -- `global`, `whole`, `development`, `variable NAME`, `default
//! VALUE` -- and the relations of its flags. The program's exit table
//! closes the root's lines.

use std::fmt::Write as _;

use crate::grammar::{
    Abbreviation, Command, Flag, Heading, Kind, Program, Reach, Relation, Repeat, Scope, Tier,
    Value,
};
use crate::help::operand_form;
use crate::scan::Order;

/// The surface of `program`'s tree.
#[must_use]
pub fn surface(program: &Program) -> String {
    let mut text = String::new();
    write_command(&mut text, program.root, &mut vec![program.root.name]);
    let _infallible = writeln!(text, "\nexit statuses (usage {})", program.usage);
    for exit in program.exits {
        let _infallible = writeln!(text, "    {}  {}", exit.status, exit.meaning);
    }
    text
}

/// The lines of `command` and of every command beneath it.
fn write_command(text: &mut String, command: &Command, path: &mut Vec<&'static str>) {
    text.push_str(&path.join(" "));
    if !command.shown {
        text.push_str("  hidden");
    }
    if command.alone {
        text.push_str("  alone");
    }
    if command.reach == Reach::Beyond {
        text.push_str("  beyond");
    }
    match command.order {
        Order::RequireOrder => text.push_str("  posix-order"),
        Order::PermuteAlways => text.push_str("  permutes-always"),
        Order::Permute => {}
    }
    if !command.exits.is_empty() {
        let statuses: Vec<String> = command
            .exits
            .iter()
            .map(|exit| exit.status.to_string())
            .collect();
        let _infallible = write!(text, "  exits {}", statuses.join(" "));
    }
    text.push('\n');
    if let Some(group) = command.group {
        let _infallible = writeln!(text, "    group {}", group.name);
    }
    if let Some(Tier::Named { by, kind: named }) = command.tier {
        let _infallible = writeln!(
            text,
            "    confirmed by the name given to {}{}",
            by.spelled(),
            kind(named)
        );
    }
    for operand in command.operands {
        let form = operand_form(operand.argument.name, operand.arity);
        let _infallible = writeln!(text, "    {form}{}", kind(operand.argument.kind));
    }
    for flag in command.flags {
        let _infallible = writeln!(text, "    {}", line(flag));
    }
    for relation in command.relations {
        let _infallible = match relation {
            Relation::Conflicts(one, other) => writeln!(
                text,
                "    {} conflicts with {}",
                one.spelled(),
                other.spelled()
            ),
            Relation::Requires(one, other) => {
                writeln!(text, "    {} requires {}", one.spelled(), other.spelled())
            }
            Relation::AtLeastOne(flags) => {
                let spelled: Vec<String> = flags.iter().map(|flag| flag.spelled()).collect();
                writeln!(text, "    one of {}", spelled.join(" "))
            }
        };
    }
    for beneath in command.commands {
        path.push(beneath.name);
        text.push('\n');
        write_command(text, beneath, path);
        path.pop();
    }
}

/// A flag's line.
fn line(flag: &Flag) -> String {
    let mut form = String::new();
    if let Some(letter) = flag.short {
        form.push('-');
        form.push(char::from(letter));
        if flag.long.is_some() {
            form.push_str(", ");
        }
    }
    if let Some(long) = flag.long {
        form.push_str("--");
        form.push_str(long);
    }
    let _infallible = match (&flag.value, flag.long.is_some()) {
        (Value::Absent, _) => Ok(()),
        (Value::Required(argument), true) => {
            write!(form, "={}{}", argument.name, kind(argument.kind))
        }
        (Value::Required(argument), false) => {
            write!(form, " {}{}", argument.name, kind(argument.kind))
        }
        (Value::Optional(argument), true) => {
            write!(form, "[={}]{}", argument.name, kind(argument.kind))
        }
        (Value::Optional(argument), false) => {
            write!(form, "[{}]{}", argument.name, kind(argument.kind))
        }
    };
    if flag.repeat == Repeat::Append {
        form.push_str("...");
    }
    if flag.scope == Scope::Global {
        form.push_str("  global");
    }
    if flag.abbreviation == Abbreviation::Whole {
        form.push_str("  whole");
    }
    if flag.heading == Heading::Development {
        form.push_str("  development");
    }
    if let Some(variable) = flag.variable {
        let _infallible = write!(form, "  variable {variable}");
    }
    if let Some(default) = flag.default {
        let _infallible = write!(form, "  default {default}");
    }
    form
}

/// What an argument is, as the surface says it after its name: nothing for
/// text, what a name names, a choice's words, and every other kind by its
/// own name in lower case -- a pair's as its two kinds'.
fn kind(kind: Kind) -> String {
    match kind {
        Kind::Text => String::new(),
        Kind::Name(what) => format!(" ({what})"),
        Kind::Choice(words) => {
            let values: Vec<String> = words.iter().map(|group| group.join(",")).collect();
            format!(" ({})", values.join("|"))
        }
        other => format!(" ({})", other.placeholder().to_ascii_lowercase()),
    }
}

#[cfg(test)]
mod tests {
    use crate::grammar::{Argument, Arity, Command, Exit, Flag, Kind, Operand, Program, Reach};
    use crate::scan::Order;
    use crate::surface::surface;

    static VERBOSE: Flag = Flag::long("verbose", "everything").short(b'v').global();
    static YES: Flag = Flag::long("yes", "confirm")
        .may_take(Argument::new("NAME", Kind::Name("device")))
        .global()
        .whole();
    static RIGHT: Flag = Flag::long("right", "a right")
        .takes(Argument::new(
            "RIGHT",
            Kind::Choice(&[&["read"], &["write", "change"]]),
        ))
        .repeated();
    static CACHE: Flag = Flag::long("cache-size", "the cache's size")
        .takes(Argument::new("SIZE", Kind::Number))
        .variable("ATOMOS_CACHE_SIZE")
        .default("8");
    static PROGRAMS: Flag = Flag::long("programs", "the image's programs")
        .takes(Argument::new("DIRECTORY", Kind::Path))
        .development();
    static HARD: Flag = Flag::letter(b'H', "follow links on the command line");
    static TABLE: Flag = Flag::letter(b't', "a table").takes(Argument::new("TABLE", Kind::Text));
    static LEVEL: Flag =
        Flag::letter(b'c', "a level").may_take(Argument::new("LEVEL", Kind::Number));
    static OK: Exit = Exit {
        status: 0,
        meaning: "if OK",
    };
    static USAGE: Exit = Exit {
        status: 2,
        meaning: "if the command line is wrong",
    };
    static ADD: Command = Command {
        flags: &[&RIGHT, &CACHE, &PROGRAMS, &HARD, &TABLE, &LEVEL],
        operands: &[
            Operand::new(Argument::new("CONFIG", Kind::Path), Arity::Optional, ""),
            Operand::new(Argument::new("NAME", Kind::Text), Arity::One, ""),
            Operand::new(Argument::new("KEY", Kind::Text), Arity::Any, ""),
            Operand::new(Argument::new("MORE", Kind::Text), Arity::Some, ""),
        ],
        exits: &[&OK, &USAGE],
        order: Order::PermuteAlways,
        ..Command::named("add", "Add an administrator")
    };
    static HIDDEN: Command = Command {
        shown: false,
        ..Command::named("__sandbox", "Be the inside of a build sandbox")
    };
    static ADMIN: Command = Command {
        commands: &[&ADD],
        order: Order::RequireOrder,
        alone: true,
        reach: Reach::Beyond,
        ..Command::named("admin", "The project's administrators")
    };
    static ROOT: Command = Command {
        flags: &[&VERBOSE, &YES],
        commands: &[&HIDDEN, &ADMIN],
        ..Command::named("atomos", "Build machines")
    };
    static PROGRAM: Program = Program {
        root: &ROOT,
        usage: 2,
        exits: &[&OK, &USAGE],
    };

    /// Verifies: REQ-ARG-12, REQ-ARG-7. Technique: syntax (every form a
    /// line can take, once; each order said). Oracle: approved (CLI-095's surface, read in review).
    #[test]
    fn every_form_of_a_command_an_operand_and_a_flag_is_one_line_of_the_surface() {
        assert_eq!(
            surface(&PROGRAM),
            "\
atomos
    -v, --verbose  global
    --yes[=NAME] (device)  global  whole

atomos __sandbox  hidden

atomos admin  alone  beyond  posix-order

atomos admin add  permutes-always  exits 0 2
    [CONFIG] (path)
    NAME
    [KEY]...
    MORE...
    --right=RIGHT (read|write,change)...
    --cache-size=SIZE (number)  variable ATOMOS_CACHE_SIZE  default 8
    --programs=DIRECTORY (path)  development
    -H
    -t TABLE
    -c[LEVEL] (number)

exit statuses (usage 2)
    0  if OK
    2  if the command line is wrong
"
        );
    }
}

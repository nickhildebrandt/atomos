// SPDX-License-Identifier: MIT OR Apache-2.0

//! `--help`, written from the tree in the GNU Coding Standards' layout
//! ("--help", 4.8.2, and coreutils' own): the usage line, the summary, the
//! description, the options with their letters and long names in two
//! columns -- the development options under a heading of their own --, the
//! commands beneath, every exit status the command gives with its meaning,
//! and the examples last.

use std::fmt::Write as _;

use crate::grammar::{Argument, Arity, Command, Flag, Heading, Kind, Program, Scope, Value};
use crate::reader::{HELP, VERSION};

/// Where an option's help begins, as coreutils aligns it.
const COLUMN: usize = 30;

/// The width the help is written to: a line of a terminal of eighty columns
/// with its last left free, as coreutils' help keeps it.
const WIDTH: usize = 79;

/// The help of the command at the end of `path`, a path the reader gave
/// ([`crate::Asked::Help`]) beginning at `program`'s root.
#[must_use]
pub fn help(program: &Program, path: &[&Command]) -> String {
    let root = [program.root];
    let path = if path.is_empty() { &root[..] } else { path };
    let command = path[path.len() - 1];
    let mut text = usage(path, command);
    options(&mut text, path, command);
    beneath(&mut text, command);
    text
}

/// The usage line, the summary and the description.
fn usage(path: &[&Command], command: &Command) -> String {
    let names: Vec<&str> = path.iter().map(|command| command.name).collect();
    let mut text = format!("Usage: {} [OPTION]...", names.join(" "));
    if command.commands.is_empty() {
        for operand in command.operands {
            let name = operand.argument.name;
            let _infallible = match operand.arity {
                Arity::One => write!(text, " {name}"),
                Arity::Optional => write!(text, " [{name}]"),
                Arity::Any => write!(text, " [{name}]..."),
                Arity::Some => write!(text, " {name}..."),
            };
        }
    } else if command.alone {
        text.push_str(" [COMMAND [ARGUMENT]...]");
    } else {
        text.push_str(" COMMAND [ARGUMENT]...");
    }
    text.push('\n');
    text.push_str(command.summary);
    text.push('\n');
    if !command.description.is_empty() {
        text.push('\n');
        text.push_str(&wrap(command.description, 0));
    }
    text
}

/// The options: the command's own and the globals of the commands above,
/// `--help`, `--version` at the root, and the development options under
/// their heading.
fn options(text: &mut String, path: &[&Command], command: &Command) {
    let mut flags: Vec<&Flag> = command.flags.to_vec();
    for above in &path[..path.len().saturating_sub(1)] {
        flags.extend(
            above
                .flags
                .iter()
                .filter(|flag| flag.scope == Scope::Global),
        );
    }
    let options: Vec<&Flag> = flags
        .iter()
        .copied()
        .filter(|flag| flag.heading == Heading::Options)
        .chain(std::iter::once(&HELP))
        .chain((path.len() <= 1).then_some(&VERSION))
        .collect();
    text.push('\n');
    if flags.iter().any(|flag| {
        flag.short.is_some() && flag.long.is_some() && matches!(flag.value, Value::Required(_))
    }) {
        text.push_str("Mandatory arguments to long options are mandatory for short options too.\n");
    }
    for flag in options {
        row(text, &column(flag), &flag_help(flag));
    }
    let development: Vec<&Flag> = flags
        .iter()
        .copied()
        .filter(|flag| flag.heading == Heading::Development)
        .collect();
    if !development.is_empty() {
        text.push_str("\nDevelopment options:\n");
        for flag in development {
            row(text, &column(flag), &flag_help(flag));
        }
    }
}

/// What follows the options: the operands, the commands shown, the exit
/// statuses and the examples.
fn beneath(text: &mut String, command: &Command) {
    if command.commands.is_empty()
        && command.operands.iter().any(|operand| {
            !operand.help.is_empty() || matches!(operand.argument.kind, Kind::Choice(_))
        })
    {
        text.push_str("\nOperands:\n");
        for operand in command.operands {
            row(
                text,
                &format!("  {}", operand.argument.name),
                &argument_help(operand.help, Some(&operand.argument)),
            );
        }
    }
    let shown: Vec<&&Command> = command
        .commands
        .iter()
        .filter(|beneath| beneath.shown)
        .collect();
    if !shown.is_empty() {
        text.push_str("\nCommands:\n");
        for beneath in shown {
            row(text, &format!("  {}", beneath.name), beneath.summary);
        }
    }
    if !command.exits.is_empty() {
        text.push_str("\nExit status:\n");
        let width = command
            .exits
            .iter()
            .map(|exit| exit.status.to_string().len())
            .max()
            .unwrap_or(1);
        for exit in command.exits {
            let _infallible = writeln!(text, " {:>width$}  {}", exit.status, exit.meaning);
        }
    }
    if !command.examples.is_empty() {
        text.push_str("\nExamples:\n");
        for example in command.examples {
            let _infallible = writeln!(text, "  $ {}", example.line);
            text.push_str(&wrap(example.says, 6));
        }
    }
}

/// What the help says of a flag: its help, its default and its variable.
fn flag_help(flag: &Flag) -> String {
    let mut said = argument_help(flag.help, flag.argument());
    if let Some(default) = flag.default {
        let _infallible = write!(said, " (default: {default})");
    }
    if let Some(variable) = flag.variable {
        let _infallible = write!(said, " [environment: {variable}]");
    }
    said
}

/// `help`, and the values of `argument` where it is a choice, as
/// coreutils says them: "WHEN is 'always', 'auto', or 'never'", a value's
/// other words after it.
fn argument_help(help: &str, argument: Option<&Argument>) -> String {
    let mut said = help.to_owned();
    let Some(Argument {
        name,
        kind: Kind::Choice(groups),
        ..
    }) = argument
    else {
        return said;
    };
    let values: Vec<String> = groups
        .iter()
        .filter_map(|group| {
            let (first, others) = group.split_first()?;
            let others: Vec<String> = others.iter().map(|word| format!("'{word}'")).collect();
            Some(if others.is_empty() {
                format!("'{first}'")
            } else {
                format!("'{first}' (also {})", others.join(", "))
            })
        })
        .collect();
    let listed = match values.as_slice() {
        [] => return said,
        [one] => one.clone(),
        [one, other] => format!("{one} or {other}"),
        [rest @ .., last] => format!("{}, or {last}", rest.join(", ")),
    };
    if !said.is_empty() {
        said.push_str("; ");
    }
    let _infallible = write!(said, "{name} is {listed}");
    said
}

/// A flag's left column: `  -o, --output=FILE`, `      --yes[=NAME]`,
/// `  -c[ARG]`.
fn column(flag: &Flag) -> String {
    let mut left = match flag.short {
        Some(letter) if flag.long.is_some() => format!("  -{}, ", char::from(letter)),
        Some(letter) => format!("  -{}", char::from(letter)),
        None => "      ".to_owned(),
    };
    if let Some(long) = flag.long {
        left.push_str("--");
        left.push_str(long);
    }
    let _infallible = match (&flag.value, flag.long.is_some()) {
        (Value::Absent, _) => Ok(()),
        (Value::Required(argument), true) => write!(left, "={}", argument.name),
        (Value::Required(argument), false) => write!(left, " {}", argument.name),
        (Value::Optional(argument), true) => write!(left, "[={}]", argument.name),
        (Value::Optional(argument), false) => write!(left, "[{}]", argument.name),
    };
    left
}

/// One row: the left column, then the help from [`COLUMN`] on, wrapped; a
/// left column too wide for it puts the help on the next line.
fn row(text: &mut String, left: &str, help: &str) {
    let wrapped = wrap(help, COLUMN);
    text.push_str(left);
    if help.trim().is_empty() {
        text.push('\n');
    } else if left.len() + 2 > COLUMN {
        text.push('\n');
        text.push_str(&wrapped);
    } else {
        text.push_str(&wrapped[left.len()..]);
    }
}

/// `text` wrapped to [`WIDTH`], every line indented by `indent`, each
/// paragraph ending in a newline and an empty line between two.
fn wrap(text: &str, indent: usize) -> String {
    let mut out = String::new();
    for (index, paragraph) in text.split("\n\n").enumerate() {
        if index > 0 {
            out.push('\n');
        }
        let mut line = " ".repeat(indent);
        let mut empty = true;
        for word in paragraph.split_whitespace() {
            if !empty && line.len() + 1 + word.len() > WIDTH {
                out.push_str(line.trim_end());
                out.push('\n');
                line = " ".repeat(indent);
                empty = true;
            }
            if !empty {
                line.push(' ');
            }
            line.push_str(word);
            empty = false;
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use crate::grammar::{Argument, Arity, Command, Example, Exit, Flag, Kind, Operand, Program};
    use crate::help::{argument_help, help};

    static VERBOSE: Flag = Flag::long("verbose", "say everything, between the steps")
        .short(b'v')
        .global();
    static YES: Flag = Flag::long("yes", "confirm writing over the device of that name")
        .may_take(Argument::new("NAME", Kind::Text))
        .global()
        .whole();
    static SETTINGS: Flag = Flag::long(
        "settings",
        "the machine's settings file, written by the installer before",
    )
    .short(b's')
    .takes(Argument::new("FILE", Kind::Path));
    static FORMAT: Flag = Flag::long("format", "how the answer is written")
        .takes(Argument::new(
            "FORMAT",
            Kind::Choice(&[&["text"], &["json"]]),
        ))
        .default("text")
        .variable("ATOMOS_FORMAT");
    static PROGRAMS: Flag = Flag::long(
        "programs-of-the-image-built-beside-this-one",
        "where the image's programs are, as the build laid them out for a test of this tree",
    )
    .takes(Argument::new("DIRECTORY", Kind::Path))
    .development();
    static LEVEL: Flag = Flag::letter(b'c', "a letter with an argument in its word")
        .may_take(Argument::new("LEVEL", Kind::Number));
    static TABLE: Flag =
        Flag::letter(b't', "a letter with an argument").takes(Argument::new("TABLE", Kind::Text));

    static OK: Exit = Exit {
        status: 0,
        meaning: "if the machine is installed",
    };
    static FAILED: Exit = Exit {
        status: 1,
        meaning: "if atomos could not do what was asked",
    };
    static USAGE: Exit = Exit {
        status: 2,
        meaning: "if the command line is wrong",
    };

    static INSTALL: Command = Command {
        description: "Writes the image onto the disks the settings name, after it has checked them all, and asks before it writes over anything.\n\nA second paragraph.",
        flags: &[&SETTINGS, &FORMAT, &PROGRAMS, &LEVEL, &TABLE],
        operands: &[
            Operand::new(
                Argument::new("CONFIG", Kind::Path),
                Arity::Optional,
                "the project",
            ),
            Operand::new(
                Argument::new("MACHINE", Kind::Name("machine")),
                Arity::One,
                "the machine to install",
            ),
            Operand::new(Argument::new("DISK", Kind::Path), Arity::Any, ""),
        ],
        examples: &[Example {
            line: "atomos install --settings router.yaml router",
            says: "Install the machine router with the settings the installer wrote",
        }],
        exits: &[&OK, &FAILED, &USAGE],
        ..Command::named("install", "Install a machine onto its disks")
    };
    static HIDDEN: Command = Command {
        shown: false,
        operands: &[Operand::new(
            Argument::new("WORD", Kind::Text),
            Arity::Some,
            "",
        )],
        ..Command::named("__complete", "Answer a shell's completion")
    };
    static ROOT: Command = Command {
        flags: &[&VERBOSE, &YES],
        commands: &[&INSTALL, &HIDDEN],
        exits: &[&OK, &USAGE],
        ..Command::named("atomos", "Build, test and install machines")
    };
    static PROGRAM: Program = Program {
        root: &ROOT,
        usage: 2,
        exits: &[&OK, &FAILED, &USAGE],
    };

    /// Verifies: REQ-ARG-9. Technique: syntax (every part of the layout
    /// once). Oracle: approved (the GNU Coding Standards' layout, as
    /// coreutils writes it).
    #[test]
    fn the_help_of_a_command_is_written_in_gnu_s_layout_with_its_exits_and_examples() {
        assert_eq!(
            help(&PROGRAM, &[&ROOT, &INSTALL]),
            "\
Usage: atomos install [OPTION]... [CONFIG] MACHINE [DISK]...
Install a machine onto its disks

Writes the image onto the disks the settings name, after it has checked them
all, and asks before it writes over anything.

A second paragraph.

Mandatory arguments to long options are mandatory for short options too.
  -s, --settings=FILE         the machine's settings file, written by the
                              installer before
      --format=FORMAT         how the answer is written; FORMAT is 'text' or
                              'json' (default: text) [environment:
                              ATOMOS_FORMAT]
  -c[LEVEL]                   a letter with an argument in its word
  -t TABLE                    a letter with an argument
  -v, --verbose               say everything, between the steps
      --yes[=NAME]            confirm writing over the device of that name
      --help                  display this help and exit

Development options:
      --programs-of-the-image-built-beside-this-one=DIRECTORY
                              where the image's programs are, as the build laid
                              them out for a test of this tree

Operands:
  CONFIG                      the project
  MACHINE                     the machine to install
  DISK

Exit status:
 0  if the machine is installed
 1  if atomos could not do what was asked
 2  if the command line is wrong

Examples:
  $ atomos install --settings router.yaml router
      Install the machine router with the settings the installer wrote
"
        );
    }

    /// Verifies: REQ-ARG-9. Technique: partition (no argument, an argument
    /// of another kind, a choice of no word, of one, two and three values,
    /// a value with other words, no help of its own). Oracle: approved (as
    /// coreutils says a choice's values: "WHEN is 'always', 'auto', or
    /// 'never'").
    #[test]
    fn a_choice_s_values_are_said_in_its_help() {
        let choice = |groups| Argument::new("WHEN", Kind::Choice(groups));
        assert_eq!(argument_help("colourise", None), "colourise");
        assert_eq!(
            argument_help("colourise", Some(&Argument::new("FILE", Kind::Path))),
            "colourise"
        );
        assert_eq!(
            argument_help("colourise", Some(&choice(&[&[]]))),
            "colourise"
        );
        assert_eq!(
            argument_help("colourise", Some(&choice(&[&["always"]]))),
            "colourise; WHEN is 'always'"
        );
        assert_eq!(
            argument_help("", Some(&choice(&[&["text"], &["json", "javascript"]]))),
            "WHEN is 'text' or 'json' (also 'javascript')"
        );
        assert_eq!(
            argument_help(
                "colourise",
                Some(&choice(&[
                    &["always", "yes", "force"],
                    &["auto"],
                    &["never"]
                ]))
            ),
            "colourise; WHEN is 'always' (also 'yes', 'force'), 'auto', or 'never'"
        );
    }

    /// Verifies: REQ-ARG-9, REQ-ARG-3. Technique: partition (a level with
    /// commands that runs alone, beside one that does not). Oracle:
    /// specification (a command named beneath it is optional, as `git
    /// stash`'s usage writes it).
    #[test]
    fn the_usage_of_a_level_that_runs_alone_names_its_command_as_optional() {
        static ALONE: Command = Command {
            commands: &[&INSTALL],
            alone: true,
            ..Command::named("stash", "Put it away, or another verb")
        };
        static AT_TOP: Command = Command {
            commands: &[&ALONE],
            ..Command::named("git", "A program")
        };
        static GIT: Program = Program {
            root: &AT_TOP,
            usage: 2,
            exits: &[],
        };
        let said = help(&GIT, &[&AT_TOP, &ALONE]);
        assert_eq!(
            said.lines().next(),
            Some("Usage: git stash [OPTION]... [COMMAND [ARGUMENT]...]")
        );
        assert_eq!(
            help(&GIT, &[&AT_TOP]).lines().next(),
            Some("Usage: git [OPTION]... COMMAND [ARGUMENT]...")
        );
    }

    /// Verifies: REQ-ARG-9. Technique: partition (the root, a level with
    /// commands, a hidden command). Oracle: approved.
    #[test]
    fn the_help_of_the_root_lists_its_shown_commands_and_the_version() {
        assert_eq!(
            help(&PROGRAM, &[&ROOT]),
            "\
Usage: atomos [OPTION]... COMMAND [ARGUMENT]...
Build, test and install machines

  -v, --verbose               say everything, between the steps
      --yes[=NAME]            confirm writing over the device of that name
      --help                  display this help and exit
      --version               output version information and exit

Commands:
  install                     Install a machine onto its disks

Exit status:
 0  if the machine is installed
 2  if the command line is wrong
"
        );
        assert_eq!(
            help(&PROGRAM, &[]),
            help(&PROGRAM, &[&ROOT]),
            "an empty path is the root's"
        );
    }
}

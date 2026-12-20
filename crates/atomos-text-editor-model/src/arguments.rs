// SPDX-License-Identifier: GPL-3.0-or-later

//! The command line's files: which to open, where in each, and whether
//! standard input is read into a document (GNOME Text Editor 51.0's
//! `editor_application_command_line`, `src/editor-application.c`, and
//! `check_early_opts`, `src/main.c`).
//!
//! `GApplication` reads the options and hands over what is left: file names,
//! `-` for standard input, and `+line:column` for where to open a file.
//! Upstream took `+line` only after its file (`file +12`), so the order
//! vi, Emacs, nano and gedit take (`+12 file`) opened a file named `+12`
//! (#810). Here a position belongs to the file before it where that file has
//! none yet, and otherwise to the file after it; `+` alone is the end of
//! the file; a `+` followed by anything that names no position is a file's
//! name, as upstream took it.

use std::ffi::{OsStr, OsString};

use crate::position::{self, Position};

/// Where in a file the command line opens it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Target {
    /// A line, and a column on it (`+12`, `+12:4`).
    At(Position),
    /// The end of the file (`+`).
    End,
}

/// A file the command line names, and where to open it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Opened {
    /// The name as written, which `GApplication` resolves against the
    /// directory of the process that was started.
    pub path: OsString,
    /// Where to open it, where a position names it.
    pub target: Option<Target>,
}

/// What the command line's arguments ask for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Arguments {
    /// The files, in order.
    pub files: Vec<Opened>,
    /// Whether standard input is read into a document (`-`).
    pub standard_input: bool,
    /// Whether `-` was named more than once, which upstream says and
    /// ignores.
    pub standard_input_twice: bool,
}

impl Arguments {
    /// What `arguments`, the command line's after its options, ask for.
    #[must_use]
    pub fn of(arguments: &[OsString]) -> Self {
        let mut read = Self::default();
        // A position written before any file waits for the next.
        let mut waiting: Option<Target> = None;
        for argument in arguments {
            if argument == "-" {
                read.standard_input_twice |= read.standard_input;
                read.standard_input = true;
                continue;
            }
            if let Some(target) = target(argument) {
                match read.files.last_mut() {
                    Some(previous) if previous.target.is_none() && waiting.is_none() => {
                        previous.target = Some(target);
                    }
                    _ => waiting = Some(target),
                }
                continue;
            }
            read.files.push(Opened {
                path: argument.clone(),
                target: waiting.take(),
            });
        }
        read
    }
}

/// The place an argument names, where it is a position: `+`, `+12`,
/// `+12:4`.
fn target(argument: &OsStr) -> Option<Target> {
    let text = argument.to_str()?.strip_prefix('+')?;
    if text.is_empty() {
        return Some(Target::End);
    }
    position::read(text).ok().map(Target::At)
}

/// Whether the command line asks for a process of its own (`--standalone`,
/// `-s`, or `s` among grouped short options), which must be known before
/// the application is made: it decides whether the process is unique.
/// Nothing after `--` is an option.
#[must_use]
pub fn standalone<I>(arguments: I) -> bool
where
    I: IntoIterator,
    I::Item: AsRef<OsStr>,
{
    for argument in arguments {
        let Some(argument) = argument.as_ref().to_str() else {
            continue;
        };
        if argument == "--" {
            return false;
        }
        if argument == "--standalone" {
            return true;
        }
        if let Some(group) = argument.strip_prefix('-')
            && !group.starts_with('-')
            && group.contains('s')
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt as _;

    use super::{Arguments, Opened, Target, standalone};
    use crate::position::Position;

    fn of(arguments: &[&str]) -> Arguments {
        Arguments::of(&arguments.iter().map(OsString::from).collect::<Vec<_>>())
    }

    fn at(line: u32, column: Option<u32>) -> Target {
        Target::At(Position { line, column })
    }

    fn opened(path: &str, target: impl Into<Option<Target>>) -> Opened {
        Opened {
            path: OsString::from(path),
            target: target.into(),
        }
    }

    #[test]
    fn a_position_after_a_file_is_the_file_s() {
        assert_eq!(
            of(&["a.txt", "+12:4", "b.txt"]).files,
            [opened("a.txt", at(12, Some(4))), opened("b.txt", None)]
        );
    }

    #[test]
    fn a_position_before_a_file_waits_for_it() {
        assert_eq!(
            of(&["+3", "notes.txt"]).files,
            [opened("notes.txt", at(3, None))]
        );
        assert_eq!(
            of(&["a.txt", "+1", "+2", "b.txt"]).files,
            [opened("a.txt", at(1, None)), opened("b.txt", at(2, None))]
        );
    }

    #[test]
    fn a_plus_alone_is_the_end_and_a_plus_word_a_file() {
        assert_eq!(
            of(&["a.txt", "+", "+x"]).files,
            [opened("a.txt", Some(Target::End)), opened("+x", None)]
        );
        assert_eq!(of(&["+9"]).files, []);
    }

    #[test]
    fn standard_input_is_asked_for_once() {
        let once = of(&["-", "a"]);
        assert!(once.standard_input && !once.standard_input_twice);
        let twice = of(&["-", "-"]);
        assert!(twice.standard_input && twice.standard_input_twice);
        assert!(!of(&[]).standard_input);
    }

    #[test]
    fn a_name_that_is_no_text_is_a_file() {
        let name = OsString::from_vec(vec![b'+', 0xff]);
        let read = Arguments::of(std::slice::from_ref(&name));
        assert_eq!(
            read.files,
            [Opened {
                path: name,
                target: None
            }]
        );
    }

    #[test]
    fn standalone_is_read_before_the_options_are() {
        assert!(standalone(["--standalone"]));
        assert!(standalone(["-s"]));
        assert!(standalone(["a", "-is"]));
        assert!(!standalone(["-i", "a.txt"]));
        assert!(!standalone(["--", "-s"]));
        assert!(!standalone(["--session"]));
        assert!(!standalone(Vec::<OsString>::new()));
        assert!(!standalone([OsString::from_vec(vec![0xff])]));
    }
}

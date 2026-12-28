// SPDX-License-Identifier: GPL-3.0-or-later

//! The Console's command line: its tree in `atomos-arguments`' model, what
//! a start read by it asks of the Console's one instance, and, until the
//! own application library takes the hand-over to the first instance
//! (brief 05-uiapplication1), the pre-filter GLib's parser is handed the
//! words after.
//!
//! # The tree
//!
//! [`COMMAND_LINE`] is the one reading of the Console's words (the owner,
//! 2026-12-23, D-20261223-0659-4: GNU's `getopt_long`), which the program
//! reads by once uiapplication1 hands its launch over; until then GLib
//! reads the command line, after [`filter`]. GNOME Console's options keep
//! their names, letters and meaning -- `--tab`,
//! `--working-directory=DIRECTORY`, `-T`/`--title=TITLE` and
//! `--command=LINE`, the line run through `/bin/sh -c` as upstream's
//! `SHELL` runs it -- and the command to run is the operands,
//! `[COMMAND [ARGUMENT]...]`, read in POSIX's order as GNU's programs that
//! run a command read theirs (`env`, `nice`, `timeout`, `nohup`: getopt's
//! leading `+`): the first operand ends the Console's options, so that
//! `atomos-console vim -R /etc/hosts` runs `vim -R /etc/hosts`, and `--`
//! ends them as well. An operand is a program and its words, run as they
//! stand, as `env` runs them; a command line for the shell is
//! `--command=LINE`.
//!
//! `-e` ("every word after it is the command", and a single word with the
//! shell's syntax run through the shell) is a reading getopt has not, and
//! the tree refuses it as any letter it does not take; the GNU way is `--`
//! or the first operand (the port record, `docs/desktop/ports/console.md`,
//! leaves keeping it to the owner, D1). Upstream's `-v` goes too: the
//! version is GNU's `--version` in every program of atomos.
//!
//! What a start asks, read by the tree, is an [`Opening`] ([`launch`]),
//! a plain value the hand-over carries to the Console's one instance as the
//! parameter of an action of the app's. A word handed on as text -- a title, a
//! command line, a command's word -- is read as UTF-8 and refused where it
//! is none: the host's service is handed each as a string. The directory
//! is handed on as the bytes it is.
//!
//! # The pre-filter
//!
//! Until then the command a terminal is started with is taken from the
//! command line before GLib reads its options, as upstream does
//! (`kgx_filter_arguments`, `kgx-utils.c`): `atomos-console -e vim
//! /etc/hosts`, `atomos-console -- make`, or `atomos-console
//! --command="ls -l"`. The words after `-e` or `--` are the command's own,
//! options of the command and not of the terminal, so they are taken out
//! before GLib parses the rest:
//!
//! - after `--`, every word is the command's, run as it is;
//! - after `-e`, every word is the command's; one word alone is a whole
//!   command line (`-e "ls -al /"`), which runs through `/bin/sh -c`
//!   where it holds a space or a character of the shell's syntax;
//! - `--command=LINE` is a command line, run through `/bin/sh -c`; the last
//!   one counts.
//!
//! Upstream looks a single word up in `PATH` and runs it directly where it
//! finds an executable. Here the terminal does not read the file system
//! for it: the host's service runs a word without a slash through the
//! shell's `exec`, which searches `PATH` in the session the shell runs
//! in, and a word that names no program fails there as it would typed.

use std::path::{Path, PathBuf};

use atomos_arguments::{
    Argument, Arity, Command, Error, Example, Exit, FAILURE, Flag, Invocation, Kind, Operand,
    Order, Program, SUCCESS, USAGE,
};

/// The shell a command line runs through, upstream's.
pub const SHELL: &str = "/bin/sh";

/// The Console's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the Console ends with: its terminals shown and closed, or handed
/// to the Console already running; its settings not installed, or its
/// application not registered; or its command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// `--tab`.
static TAB: Flag = Flag::long(
    "tab",
    "open a tab in the window last used rather than a new window",
);

/// `--working-directory=DIRECTORY`.
static WORKING_DIRECTORY: Flag = Flag::long(
    "working-directory",
    "start in DIRECTORY, a relative one taken from the current directory",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// `-T`, `--title=TITLE`.
static TITLE: Flag = Flag::long("title", "give the terminal the initial title TITLE")
    .short(b'T')
    .takes(Argument::new("TITLE", Kind::Text).read_as::<String>());

/// `--command=LINE`.
static LINE: Flag = Flag::long(
    "command",
    "run the command line LINE through /bin/sh rather than the shell",
)
.takes(Argument::new("LINE", Kind::Text).read_as::<String>());

/// The program.
static ROOT: Command = Command {
    description: "Opens a window of the terminal -- or, with --tab, a tab in the window last \
                  used -- running the person's shell, or COMMAND with its ARGUMENTs, or the \
                  command line LINE through /bin/sh. The first operand ends the options, as \
                  env and nohup read theirs: every word after COMMAND is its own, and -- ends \
                  the options as well. A second start opens in the window of the first.",
    flags: &[&TAB, &WORKING_DIRECTORY, &TITLE, &LINE],
    operands: &[
        Operand::new(
            Argument::new("COMMAND", Kind::Text).read_as::<String>(),
            Arity::Optional,
            "the program to run rather than the shell",
        ),
        Operand::new(
            Argument::new("ARGUMENT", Kind::Text).read_as::<String>(),
            Arity::Any,
            "its words, given to it as they stand",
        ),
    ],
    examples: &[
        Example {
            line: "atomos-console vim -R /etc/hosts",
            says: "runs vim -R /etc/hosts in a new window",
        },
        Example {
            line: "atomos-console --tab --working-directory=/srv",
            says: "opens a tab in the window last used, its shell in /srv",
        },
        Example {
            line: "atomos-console --title=Build --command='make && make check'",
            says: "runs the command line through /bin/sh, the terminal titled Build",
        },
    ],
    exits: &EXITS,
    order: Order::RequireOrder,
    ..Command::named("atomos-console", "Run a shell or a command in a terminal")
};

/// What a start of the Console asks of its one instance: a terminal, in a
/// tab of the window last used or in a new window, in a directory, titled,
/// running a command or the person's shell.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Opening {
    /// Whether the terminal opens as a tab in the window last used, where
    /// one is open, rather than in a new window (`--tab`).
    pub tab: bool,
    /// The directory it starts in, absolute where the start was given one
    /// (`--working-directory`); none, the shell's own.
    pub directory: Option<PathBuf>,
    /// Its initial title (`--title`).
    pub title: Option<String>,
    /// The command it runs, its program first; empty, the person's shell.
    pub command: Vec<String>,
}

/// What `invocation`, the Console's command line read by its tree, asks
/// of the Console's one instance, a relative directory taken from
/// `current`, the directory the Console was started in. A start without a
/// word asks for a terminal in a new window, as upstream's command line
/// does.
///
/// # Errors
///
/// `--command` together with a command's words: upstream's "Cannot use
/// both --command and positional parameters", refused in GNU's words as
/// the first word, an operand no operand takes, with the usage status.
pub fn launch(invocation: &Invocation, current: &Path) -> Result<Opening, Error> {
    // Each value was checked by the tree's reading as the type it is
    // read as here, so that reading it again cannot fail.
    let line = invocation.value::<String>(&LINE).ok().flatten();
    let mut command = invocation.operand::<String>(0).unwrap_or_default();
    command.extend(invocation.operand::<String>(1).unwrap_or_default());
    let command = match line {
        Some(line) => {
            if let Some(first) = command.first() {
                return Err(Error {
                    path: vec![COMMAND_LINE.root],
                    refusal: atomos_arguments::Refusal::ExtraOperand(first.into()),
                    status: COMMAND_LINE.usage,
                });
            }
            through_shell(&line)
        }
        None => command,
    };
    Ok(Opening {
        tab: invocation.flag(&TAB),
        directory: invocation
            .value::<PathBuf>(&WORKING_DIRECTORY)
            .ok()
            .flatten()
            .map(|directory| current.join(directory)),
        title: invocation.value::<String>(&TITLE).ok().flatten(),
        command,
    })
}

/// The option that ends the terminal's options.
const END: &str = "--";

/// The option after which the command follows.
const EXECUTE: &str = "-e";

/// The option whose value is a command line.
const COMMAND: &str = "--command";

/// The characters that make a single word a command line for the shell.
const SHELL_SYNTAX: &[char] = &[
    ' ', '\t', '\n', ';', '&', '|', '<', '>', '(', ')', '$', '`', '\\', '"', '\'', '*', '?', '[',
    '#', '~', '=', '%', '{', '}',
];

/// What the command line holds: the terminal's own arguments, the
/// program's name first, and the command, where one was given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filtered {
    /// The arguments GLib parses.
    pub options: Vec<String>,
    /// The command to run in the terminal, its program first.
    pub command: Option<Vec<String>>,
}

/// Why a command line is refused, upstream's two messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// `--command` without its value.
    #[error("Missing argument for --command")]
    MissingCommand,
    /// `--command` and the words of `-e` or `--` together.
    #[error("Cannot use both --command and positional parameters")]
    Both,
}

/// `arguments`, the command's words taken out.
///
/// # Errors
///
/// [`Refusal`] where `--command` has no value, or comes with `-e` or `--`.
pub fn filter(arguments: &[String]) -> Result<Filtered, Refusal> {
    let mut options = Vec::with_capacity(arguments.len());
    let mut line: Option<&str> = None;
    let mut words: Option<Vec<String>> = None;
    for (index, argument) in arguments.iter().enumerate() {
        if index == 0 {
            options.push(argument.clone());
            continue;
        }
        let following = || arguments[index + 1..].to_vec();
        if argument == END {
            words = Some(following());
            break;
        }
        if argument == EXECUTE {
            let mut command = following();
            if let [word] = command.as_slice() {
                command = single(word);
            }
            words = Some(command);
            break;
        }
        if argument == COMMAND {
            return Err(Refusal::MissingCommand);
        }
        if let Some(value) = argument
            .strip_prefix(COMMAND)
            .and_then(|tail| tail.strip_prefix('='))
        {
            if value.is_empty() {
                return Err(Refusal::MissingCommand);
            }
            line = Some(value);
            continue;
        }
        options.push(argument.clone());
    }
    let command = match (line, words) {
        (Some(_), Some(words)) if !words.is_empty() => return Err(Refusal::Both),
        (Some(line), _) => Some(through_shell(line)),
        (None, Some(words)) if !words.is_empty() => Some(words),
        (None, _) => None,
    };
    Ok(Filtered { options, command })
}

/// The command of a single word after `-e`: the word as a program where
/// it is one, else a command line.
fn single(word: &str) -> Vec<String> {
    if word.is_empty() || word.contains(SHELL_SYNTAX) {
        through_shell(word)
    } else {
        vec![word.to_owned()]
    }
}

/// `line`, run by the shell.
fn through_shell(line: &str) -> Vec<String> {
    vec![SHELL.to_owned(), "-c".to_owned(), line.to_owned()]
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    use atomos_arguments::{Asked, Environment, faults, read};

    use super::{COMMAND_LINE, Opening, launch};

    /// The directory the tests' starts are made in.
    const CURRENT: &str = "/home/person";

    /// What `words` ask of the Console, or why they are refused, in GNU's
    /// words.
    fn asked(words: &[&str]) -> Result<Opening, String> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        let refused = |error: atomos_arguments::Error| {
            String::from_utf8_lossy(&error.refusal.text()).into_owned()
        };
        match read(&COMMAND_LINE, &words, &Environment::default()).map_err(refused)? {
            Asked::Run(invocation) => launch(&invocation, Path::new(CURRENT)).map_err(refused),
            Asked::Help(_) => Err("the help".to_owned()),
            Asked::Version => Err("the version".to_owned()),
        }
    }

    /// `words` as owned strings.
    fn owned(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// Verifies: REQ-ARG-16. Technique: partition -- no word, the help,
    /// the version, each option alone, by its letter and by a prefix.
    /// Oracle: specification (GNOME Console's options, `--tab`,
    /// `--working-directory`, `-T`/`--title`, `--command`; its version
    /// GNU's `--version`, upstream's `-v` gone; `getopt_long`'s reading of
    /// prefixes; the tree has no fault, REQ-ARG-8).
    #[test]
    fn each_option_asks_what_gnome_console_s_does() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
        assert_eq!(asked(&[]), Ok(Opening::default()));
        assert_eq!(asked(&["--help"]).err().as_deref(), Some("the help"));
        assert_eq!(asked(&["--version"]).err().as_deref(), Some("the version"));
        assert_eq!(
            asked(&["-v"]).err().as_deref(),
            Some("invalid option -- 'v'")
        );
        assert_eq!(
            asked(&["--tab"]),
            Ok(Opening {
                tab: true,
                ..Opening::default()
            })
        );
        assert_eq!(
            asked(&["--working-directory=/srv"]),
            Ok(Opening {
                directory: Some(PathBuf::from("/srv")),
                ..Opening::default()
            })
        );
        assert_eq!(
            asked(&["--working-directory", "share"]),
            Ok(Opening {
                directory: Some(PathBuf::from("/home/person/share")),
                ..Opening::default()
            }),
            "a relative directory is the start's"
        );
        assert_eq!(
            asked(&["--working-directory="]).err().as_deref(),
            Some("invalid argument '' for '--working-directory': an empty path")
        );
        for words in [
            &["-T", "Job"][..],
            &["-TJob"],
            &["--title=Job"],
            &["--ti", "Job"],
        ] {
            assert_eq!(
                asked(words),
                Ok(Opening {
                    title: Some("Job".to_owned()),
                    ..Opening::default()
                }),
                "{words:?}"
            );
        }
        assert_eq!(
            asked(&["--t"]).err().as_deref(),
            Some("option '--t' is ambiguous; possibilities: '--tab' '--title'")
        );
    }

    /// Verifies: REQ-ARG-16. Technique: partition -- a command line, the
    /// last of two, one given in the next word, one given without its
    /// value. Oracle: specification (GNOME Console's `--command`, run
    /// through upstream's `/bin/sh -c`, the last one counting;
    /// `getopt_long`'s required argument, in its word or the next).
    #[test]
    fn a_command_line_runs_through_the_shell_and_the_last_counts() {
        let through_shell = |line: &str| {
            Ok(Opening {
                command: owned(&["/bin/sh", "-c", line]),
                ..Opening::default()
            })
        };
        assert_eq!(asked(&["--command=ls -al /"]), through_shell("ls -al /"));
        assert_eq!(
            asked(&["--command=foo", "--command=bar"]),
            through_shell("bar")
        );
        assert_eq!(
            asked(&["--command", "ls"]),
            through_shell("ls"),
            "upstream's item 16: the value is the next word, as getopt reads it"
        );
        assert_eq!(asked(&["--command=ls", "--"]), through_shell("ls"));
        assert_eq!(
            asked(&["--command"]).err().as_deref(),
            Some("option '--command' requires an argument")
        );
        assert_eq!(
            asked(&["--commandbutnot"]).err().as_deref(),
            Some("unrecognized option '--commandbutnot'")
        );
    }

    /// Verifies: REQ-ARG-16. Technique: partition -- a command after `--`,
    /// a command as the first operand with options of its own after it,
    /// the Console's own options before it, a word with the shell's syntax,
    /// `--` alone, upstream's `-e`, and a command line with a command's
    /// words. Oracle: specification (POSIX's utility syntax guidelines,
    /// 12.2, as getopt's leading `+` reads them -- the first operand ends
    /// the options, `--` ends them --; `env`'s `COMMAND [ARG]...`; GNOME
    /// Console's "Cannot use both --command and positional parameters").
    #[test]
    fn the_first_operand_ends_the_options_and_is_the_command() {
        let running = |words: &[&str]| {
            Ok(Opening {
                command: owned(words),
                ..Opening::default()
            })
        };
        assert_eq!(
            asked(&["--", "ls", "-al", "/"]),
            running(&["ls", "-al", "/"])
        );
        assert_eq!(asked(&["ls", "-al", "/"]), running(&["ls", "-al", "/"]));
        assert_eq!(asked(&["sl"]), running(&["sl"]));
        assert_eq!(
            asked(&["vim", "-R", "--tab", "--", "/etc/hosts"]),
            running(&["vim", "-R", "--tab", "--", "/etc/hosts"]),
            "every word after the command is its own"
        );
        assert_eq!(
            asked(&["--", "ls -al /"]),
            running(&["ls -al /"]),
            "an operand never runs through the shell"
        );
        assert_eq!(
            asked(&["-T", "Directory listing", "--tab", "vim", "/"]),
            Ok(Opening {
                tab: true,
                title: Some("Directory listing".to_owned()),
                command: owned(&["vim", "/"]),
                ..Opening::default()
            })
        );
        assert_eq!(asked(&["--"]), Ok(Opening::default()));
        assert_eq!(
            asked(&["-e", "vim"]).err().as_deref(),
            Some("invalid option -- 'e'")
        );
        assert_eq!(
            asked(&["--command=ls", "--", "vim", "-R"]).err().as_deref(),
            Some("extra operand 'vim'")
        );
        assert_eq!(
            asked(&["--command=ls", "vim"]).err().as_deref(),
            Some("extra operand 'vim'")
        );
    }

    /// Verifies: REQ-ARG-16. Technique: partition -- a title, a command
    /// line and a command's word that are no UTF-8, and a directory that
    /// is none. Oracle: specification (the host's service takes a title
    /// and a command as strings, a directory as bytes; the reader's refusal
    /// of a word its type does not read, "invalid argument ... for ...").
    #[test]
    fn text_handed_on_is_utf_8_and_a_directory_any_bytes() {
        use std::os::unix::ffi::OsStringExt;
        let ask = |words: Vec<Vec<u8>>| {
            let words: Vec<OsString> = words.into_iter().map(OsString::from_vec).collect();
            match read(&COMMAND_LINE, &words, &Environment::default()) {
                Ok(Asked::Run(invocation)) => {
                    launch(&invocation, Path::new(CURRENT)).map_err(|error| error.refusal.text())
                }
                Ok(_) => Err(b"asked".to_vec()),
                Err(error) => Err(error.refusal.text()),
            }
        };
        assert_eq!(
            ask(vec![b"-T".to_vec(), b"\xff".to_vec()]),
            Err(b"invalid argument '\\377' for '--title': not UTF-8".to_vec())
        );
        assert_eq!(
            ask(vec![b"--command=\xff".to_vec()]),
            Err(b"invalid argument '\\377' for '--command': not UTF-8".to_vec())
        );
        assert_eq!(
            ask(vec![b"cat".to_vec(), b"\xff".to_vec()]),
            Err(b"invalid argument '\\377' for 'ARGUMENT': not UTF-8".to_vec())
        );
        assert_eq!(
            ask(vec![b"--working-directory=/srv/\xff".to_vec()]),
            Ok(Opening {
                directory: Some(PathBuf::from(OsString::from_vec(b"/srv/\xff".to_vec()))),
                ..Opening::default()
            })
        );
    }
}

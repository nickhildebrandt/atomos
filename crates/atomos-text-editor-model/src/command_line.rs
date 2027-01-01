// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The Text Editor's command line, GNOME Text Editor 51.0's (`src/main.c`
//! and `editor_application_command_line`, `src/editor-application.c`):
//! `-i`/`--ignore-session`, `-n`/`--new-window`, `-s`/`--standalone` and
//! the files to open, declared as its tree in `atomos-arguments`' model
//! (the owner, 2026-12-23, D-20261223-0659-4), and the [`Launch`] a command
//! line read by it asks. Upstream's `--version` stays as GNU's, which the
//! reader answers.
//!
//! The tree reads the options as `getopt_long` does -- before, between or
//! after the files, `--` ending them -- and hands the rest over as
//! operands, `-` among them; what each operand names, a file, standard
//! input or a position, is the model's reading ([`Arguments::of`]), as
//! upstream read the words GLib left it.
//!
//! The launch is what the program hands its one instance -- its own, or
//! the one running already -- as upstream's command line handed it: the
//! files opened, in a new window where asked, the `new-window` action
//! without files, else an activation. A file's position goes first, by an
//! action of its own: opening files carries files and a hint alone. A
//! launch that reads standard input runs as a process apart, which reads
//! its own: a file descriptor travels by neither an action nor the opening
//! of files, as upstream's command line passed it over the bus.
//!
//! GLib still reads the program's command line; the program reads it by
//! this tree, and hands the launch over, once the desktop's own
//! application library takes the hand-over to the first instance
//! (05-uiapplication1).

use std::ffi::OsString;

use atomos_arguments::{
    APP_SERVICE, Argument, Arity, Command, Example, Exit, FAILURE, Flag, Invocation, Kind, Operand,
    Program, SUCCESS, USAGE,
};

use crate::arguments::{Arguments, Target};

/// The Text Editor's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the Text Editor ends with: its windows closed, its settings not
/// installed or its name on the bus not taken, or its command line
/// refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// `-i`, `--ignore-session`: upstream's "Do not restore session at
/// startup"; the session is then not written either (the port record's
/// item 38).
static IGNORE_SESSION: Flag =
    Flag::long("ignore-session", "neither restore the session nor write it").short(b'i');

/// `-n`, `--new-window`: upstream's "Open provided files in a new window",
/// of the Text Editor running already.
static NEW_WINDOW: Flag = Flag::long(
    "new-window",
    "open the files in a new window of the running Text Editor",
)
.short(b'n');

/// `-s`, `--standalone`: upstream's "Run a new instance of Text Editor
/// (implies --ignore-session)".
static STANDALONE: Flag = Flag::long(
    "standalone",
    "run a Text Editor of its own beside the running one (implies --ignore-session)",
)
.short(b's');

/// The program.
static ROOT: Command = Command {
    description: "Opens each FILE, a file's name or an address, in the Text Editor: a second \
                  start hands its files to the first. A FILE of '-' reads standard input into \
                  a new document, in a Text Editor of its own. '+LINE', '+LINE:COLUMN' or '+' \
                  (the end) before or after a file places that file's cursor.",
    flags: &[&IGNORE_SESSION, &NEW_WINDOW, &STANDALONE, &APP_SERVICE],
    // Any word: a file's name, `-` and a position alike, which the model
    // reads ([`Arguments::of`]), an empty one too, as upstream took it.
    operands: &[Operand::new(
        Argument::new("FILE", Kind::Path).read_as::<OsString>(),
        Arity::Any,
        "a file to open, '-' for standard input, or a position in the file beside it",
    )],
    examples: &[
        Example {
            line: "atomos-text-editor +12:4 notes.txt",
            says: "Open notes.txt with its cursor on line 12, column 4",
        },
        Example {
            line: "atomos-text-editor --new-window a.txt b.txt",
            says: "Open a.txt and b.txt in a new window of the running Text Editor",
        },
    ],
    exits: &EXITS,
    ..Command::named("atomos-text-editor", "View and edit text files")
};

/// What a launch of the Text Editor asks: the process it runs in, and what
/// it hands the program's one instance -- its actions, in order; then its
/// files opened, in a new window where asked; an activation where it hands
/// neither.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launch {
    /// The process the launch runs in.
    pub process: Process,
    /// The application's actions, activated in this order before the files
    /// are opened.
    pub actions: Vec<Action>,
    /// The files to open, each its word as written, which the launch reads
    /// against its own directory, as GIO reads a command line's argument.
    pub files: Vec<OsString>,
    /// Whether the files are opened in a new window: the hint `new-window`,
    /// upstream's.
    pub in_new_window: bool,
    /// Whether standard input was named more than once, which the
    /// launching process says, as upstream said it, and reads once.
    pub standard_input_twice: bool,
}

/// How a launch's process runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Process {
    /// One with the instance every launcher reaches: that instance where
    /// none runs yet, else a launch handed to it, which ends once it is.
    Shared {
        /// Whether the instance restores the session and writes it: not
        /// where the launch ignores it (`--ignore-session`).
        kept: bool,
    },
    /// A process apart, which owns no name on the bus and neither restores
    /// nor writes the shared session (`--standalone`; upstream wrote it
    /// from both, #455).
    Apart {
        /// Whether it reads its own standard input into a document (`-`).
        standard_input: bool,
    },
}

/// An application action a launch hands the instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// `file`, as the launch reads it, is opened at `target`: new, an
    /// action of the app's, as upstream's instance noted it from the
    /// command line it was handed (`set_open_position`).
    OpenAt {
        /// The file's word as written.
        file: OsString,
        /// Where its cursor is placed.
        target: Target,
    },
    /// A new window, the app's `app.new-window`, which a launch without
    /// files asks with `--new-window`.
    NewWindow,
}

/// What `invocation`, a command line [`COMMAND_LINE`] read, asks of the
/// launch. `--standalone` and standard input run apart: a process apart is
/// always its own instance's first launch, which shows a window in any
/// case, so it takes no `--new-window` -- as upstream's first instance took
/// none, honouring it only from a launch it was handed.
#[must_use]
pub fn launch(invocation: &Invocation) -> Launch {
    let arguments = Arguments::of(&invocation.operands);
    let process = if invocation.flag(&STANDALONE) || arguments.standard_input {
        Process::Apart {
            standard_input: arguments.standard_input,
        }
    } else {
        Process::Shared {
            kept: !invocation.flag(&IGNORE_SESSION),
        }
    };
    let new_window = invocation.flag(&NEW_WINDOW) && matches!(process, Process::Shared { .. });
    let mut actions: Vec<Action> = arguments
        .files
        .iter()
        .filter_map(|opened| {
            opened.target.map(|target| Action::OpenAt {
                file: opened.path.clone(),
                target,
            })
        })
        .collect();
    let files: Vec<OsString> = arguments
        .files
        .into_iter()
        .map(|opened| opened.path)
        .collect();
    if new_window && files.is_empty() {
        actions.push(Action::NewWindow);
    }
    Launch {
        process,
        actions,
        in_new_window: new_window && !files.is_empty(),
        files,
        standard_input_twice: arguments.standard_input_twice,
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use atomos_arguments::{Asked, Environment, faults, read};

    use super::{Action, COMMAND_LINE, Launch, Process, launch};
    use crate::arguments::Target;
    use crate::position::Position;

    /// What `words` ask of the Text Editor's launch, none where they ask
    /// for the help or the version; or why they are refused.
    fn asked(words: &[&str]) -> Result<Option<Launch>, String> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        match read(&COMMAND_LINE, &words, &Environment::default()) {
            Ok(Asked::Run(invocation)) => Ok(Some(launch(&invocation))),
            Ok(Asked::Help(_) | Asked::Version) => Ok(None),
            Err(error) => Err(String::from_utf8_lossy(&error.refusal.text()).into_owned()),
        }
    }

    /// The launch `words` ask, which the tree reads as one to run.
    fn launched(words: &[&str]) -> Launch {
        asked(words)
            .unwrap_or_else(|why| panic!("{words:?}: {why}"))
            .unwrap_or_else(|| panic!("{words:?} ask for the help or the version"))
    }

    /// A launch of the shared process, keeping the session, that opens
    /// `files` and activates `actions`.
    fn shared(actions: Vec<Action>, files: &[&str]) -> Launch {
        Launch {
            process: Process::Shared { kept: true },
            actions,
            files: files.iter().map(OsString::from).collect(),
            in_new_window: false,
            standard_input_twice: false,
        }
    }

    /// The action that opens `file` at `line` and `column`.
    fn open_at(file: &str, line: u32, column: Option<u32>) -> Action {
        Action::OpenAt {
            file: OsString::from(file),
            target: Target::At(Position { line, column }),
        }
    }

    /// Verifies: REQ-ARG-16. Technique: partition -- no word; each option
    /// by its letter, clustered, by its long name and by a prefix of it;
    /// options between and after the files; `--` before words named as
    /// options; an empty word; the help and the version, also after
    /// `--standalone`; upstream's `-v` and a hidden option it had. Oracle:
    /// specification (GNOME Text Editor 51.0's options,
    /// `src/editor-application.c:764-766`; glibc's `getopt_long`, which
    /// permutes and takes `-` as an operand; the tree has no fault,
    /// REQ-ARG-8).
    #[test]
    fn the_options_are_upstream_s_read_as_getopt_long_reads_them() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
        assert_eq!(asked(&[]), Ok(Some(shared(Vec::new(), &[]))));
        let ignoring = Launch {
            process: Process::Shared { kept: false },
            ..shared(vec![Action::NewWindow], &[])
        };
        for words in [
            &["-i", "-n"][..],
            &["-in"],
            &["--ignore-session", "--new-window"],
            &["--ign", "--new"],
        ] {
            assert_eq!(asked(words), Ok(Some(ignoring.clone())), "{words:?}");
        }
        let apart = Launch {
            process: Process::Apart {
                standard_input: false,
            },
            ..shared(Vec::new(), &[])
        };
        assert_eq!(asked(&["-s"]), Ok(Some(apart.clone())));
        assert_eq!(asked(&["--sta", "-i"]), Ok(Some(apart)));
        assert_eq!(
            asked(&["a.txt", "-n", "b.txt", "--ignore-session"]),
            Ok(Some(Launch {
                process: Process::Shared { kept: false },
                in_new_window: true,
                ..shared(Vec::new(), &["a.txt", "b.txt"])
            }))
        );
        assert_eq!(
            asked(&["--", "-n", "--standalone"]),
            Ok(Some(shared(Vec::new(), &["-n", "--standalone"])))
        );
        assert_eq!(asked(&[""]), Ok(Some(shared(Vec::new(), &[""]))));
        assert_eq!(asked(&["--help"]), Ok(None));
        assert_eq!(asked(&["--version"]), Ok(None));
        assert_eq!(asked(&["--standalone", "--version"]), Ok(None));
        assert_eq!(asked(&["-v"]), Err("invalid option -- 'v'".to_owned()));
        assert_eq!(
            asked(&["--exit-after-startup"]),
            Err("unrecognized option '--exit-after-startup'".to_owned())
        );
    }

    /// Verifies: REQ-ARG-16. Technique: partition -- `--new-window` with
    /// and without files, shared and apart; positions before and after
    /// their files and the end, an address; standard input alone, with a
    /// file, twice, with `--new-window`. Oracle: specification (GNOME Text
    /// Editor 51.0's `editor_application_command_line`: positions noted
    /// before the files open, files opened with the hint `new-window`, the
    /// `new-window` action without files, else an activation; the port's
    /// standard input read in a process apart, whose instance is its own
    /// first, which takes no `--new-window`).
    #[test]
    fn each_command_line_asks_the_launch_upstream_s_handed_its_instance() {
        assert_eq!(launched(&["-n"]), shared(vec![Action::NewWindow], &[]));
        assert_eq!(
            launched(&["-n", "a.txt", "sftp://host/b.txt"]),
            Launch {
                in_new_window: true,
                ..shared(Vec::new(), &["a.txt", "sftp://host/b.txt"])
            }
        );
        let apart = Process::Apart {
            standard_input: false,
        };
        assert_eq!(
            launched(&["-s", "-n"]),
            Launch {
                process: apart,
                ..shared(Vec::new(), &[])
            }
        );
        assert_eq!(
            launched(&["-s", "-n", "a.txt"]),
            Launch {
                process: apart,
                ..shared(Vec::new(), &["a.txt"])
            }
        );
        assert_eq!(
            launched(&["+3:2", "a.txt", "b.txt", "+", "c.txt", "d.txt", "+7"]),
            shared(
                vec![
                    open_at("a.txt", 3, Some(2)),
                    Action::OpenAt {
                        file: OsString::from("b.txt"),
                        target: Target::End,
                    },
                    open_at("d.txt", 7, None),
                ],
                &["a.txt", "b.txt", "c.txt", "d.txt"],
            )
        );
        let piped = Process::Apart {
            standard_input: true,
        };
        assert_eq!(
            launched(&["-"]),
            Launch {
                process: piped,
                ..shared(Vec::new(), &[])
            }
        );
        assert_eq!(
            launched(&["-n", "-", "+2", "a.txt", "-"]),
            Launch {
                process: piped,
                standard_input_twice: true,
                ..shared(vec![open_at("a.txt", 2, None)], &["a.txt"])
            }
        );
    }
}

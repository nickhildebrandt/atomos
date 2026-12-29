// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The Archive Manager's command line, GNOME File Roller's
//! (`src/fr-application.c`, `README_COMMANDLINE`): the archives to open,
//! or the batch options that add files to an archive or extract archives
//! and then quit, declared as its tree in `atomos-arguments`' model (the
//! owner, 2026-12-23, D-20261223-0659-4). Upstream's names, letters and
//! meanings are kept; its `-v` goes, the version being GNU's `--version`
//! in every program of atomos, and `-h` is `--extract-here`'s alone, the
//! help being `--help`.
//!
//! What the words ask is a [`Launch`] ([`launch`]): a [`Batch`], or none,
//! and the files named -- a plain value, free of any toolkit, which the
//! program hands to its one instance to open, or, for a batch, to the
//! process apart that works on them. The tree is what the program reads
//! by once the desktop's own application library takes the hand-over to
//! the first instance (`uiapplication1`); until then GLib reads it.

use std::ffi::OsString;
use std::path::PathBuf;

use atomos_arguments::{
    APP_SERVICE, Argument, Arity, Command, FAILURE, Flag, Invocation, Kind, Operand, Program,
    SUCCESS, USAGE,
};

/// The Archive Manager's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the Archive Manager ends with: shown and closed or its batch run,
/// its settings not installed, or its command line refused.
static EXITS: [&atomos_arguments::Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// `-a, --add-to=ARCHIVE`.
static ADD_TO: Flag = Flag::long(
    "add-to",
    "add the files to ARCHIVE, made where it is missing, and quit",
)
.short(b'a')
.takes(Argument::new("ARCHIVE", Kind::Path));

/// `-d, --add`.
static ADD: Flag = Flag::long(
    "add",
    "add the files, asking for the archive's name, and quit",
)
.short(b'd');

/// `-e, --extract-to=FOLDER`.
static EXTRACT_TO: Flag = Flag::long("extract-to", "extract the archives into FOLDER and quit")
    .short(b'e')
    .takes(Argument::new("FOLDER", Kind::Path));

/// `-f, --extract`.
static EXTRACT: Flag = Flag::long(
    "extract",
    "extract the archives, asking for the destination folder, and quit",
)
.short(b'f');

/// `-h, --extract-here`.
static EXTRACT_HERE: Flag = Flag::long(
    "extract-here",
    "extract each archive beside it, into a new folder named after it where it holds more \
     than one item at its top, and quit",
)
.short(b'h');

/// `--default-dir=FOLDER`.
static DEFAULT_DIR: Flag = Flag::long("default-dir", "the folder --add and --extract start in")
    .takes(Argument::new("FOLDER", Kind::Path));

/// `--force`.
static FORCE: Flag = Flag::long("force", "make the destination folder without asking");

/// `--notify`.
static NOTIFY: Flag = Flag::long("notify", "say by a notification when the work is done");

/// The program.
static ROOT: Command = Command {
    description: "Opens each archive named in a window of its own. With --add-to or --add, adds \
                  the files named to an archive; with --extract-to, --extract or \
                  --extract-here, extracts the archives named; such a batch runs in a process \
                  of its own, which quits once the work is done. A start without a batch is \
                  served by the one already running.",
    flags: &[
        &ADD_TO,
        &ADD,
        &EXTRACT_TO,
        &EXTRACT,
        &EXTRACT_HERE,
        &DEFAULT_DIR,
        &FORCE,
        &NOTIFY,
        &APP_SERVICE,
    ],
    operands: &[Operand::new(
        Argument::new("FILE", Kind::Path),
        Arity::Any,
        "an archive to open or extract, or a file to add",
    )],
    exits: &EXITS,
    ..Command::named("atomos-archive-manager", "Create and modify an archive")
};

/// What the command line's batch options ask (upstream's
/// `fr_application_command_line`): files added to an archive, or archives
/// extracted, in a window of a process apart that quits once the work is
/// done.
#[expect(
    clippy::struct_excessive_bools,
    reason = "one field for each of the command line's switches, as the tree declares them"
)]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Batch {
    /// `--add-to`: the archive files are added to.
    pub add_to: Option<PathBuf>,
    /// `--add`: add files, asking the archive's name.
    pub add: bool,
    /// `--extract-to`: the folder archives are extracted into.
    pub extract_to: Option<PathBuf>,
    /// `--extract`: extract archives, asking where to.
    pub extract: bool,
    /// `--extract-here`: extract archives beside themselves.
    pub extract_here: bool,
    /// `--default-dir`: the folder `--add` and `--extract` start in.
    pub default_dir: Option<PathBuf>,
    /// `--force`: make the destination folder without asking.
    pub force: bool,
    /// `--notify`: a notification at the end.
    pub notify: bool,
}

impl Batch {
    /// Whether the batch adds files, rather than extracting archives.
    #[must_use]
    pub const fn adds(&self) -> bool {
        self.add_to.is_some() || self.add
    }

    /// The batch where its options ask one -- an option that adds or
    /// extracts; `--force`, `--notify` and `--default-dir` alone ask
    /// nothing, as upstream -- else none.
    #[must_use]
    pub fn asked(self) -> Option<Self> {
        let asked = self.adds() || self.extract_to.is_some() || self.extract || self.extract_here;
        asked.then_some(self)
    }
}

/// What a start of the Archive Manager asks of it, free of any toolkit.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Launch {
    /// The batch the options ask, run in a process apart that quits once
    /// it is done; none for a start the one instance serves.
    pub batch: Option<Batch>,
    /// The files named, each word as it was given -- a path or a URI,
    /// which the program makes a file of as GLib's
    /// `g_file_new_for_commandline_arg` does: the archives to open or
    /// extract, or the files to add. With no batch and none named, the
    /// start is an activation, which shows the window shown last.
    pub files: Vec<OsString>,
}

/// What `invocation`, read by [`COMMAND_LINE`], asks: the batch, if any
/// ([`Batch::asked`]), and the files named.
#[must_use]
pub fn launch(invocation: &Invocation) -> Launch {
    let batch = Batch {
        add_to: path(invocation, &ADD_TO),
        add: invocation.flag(&ADD),
        extract_to: path(invocation, &EXTRACT_TO),
        extract: invocation.flag(&EXTRACT),
        extract_here: invocation.flag(&EXTRACT_HERE),
        default_dir: path(invocation, &DEFAULT_DIR),
        force: invocation.flag(&FORCE),
        notify: invocation.flag(&NOTIFY),
    };
    Launch {
        batch: batch.asked(),
        files: invocation.operands.clone(),
    }
}

/// The path the last `flag` given names, as it was given -- not resolved
/// against the working folder, as GLib's `G_OPTION_ARG_FILENAME` gave it
/// upstream. The tree reads each such word as a path where it stands, so
/// that a word read here is one.
fn path(invocation: &Invocation, flag: &Flag) -> Option<PathBuf> {
    invocation.value::<PathBuf>(flag).ok().flatten()
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use atomos_arguments::{Asked, Environment, faults, read};

    use super::{Batch, COMMAND_LINE, launch};

    /// What `words` ask of the Archive Manager -- its batch, if any, and
    /// the files named -- or why they are refused; the help and the
    /// version as their names.
    fn asked(words: &[&str]) -> Result<(Option<Batch>, Vec<OsString>), String> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        match read(&COMMAND_LINE, &words, &Environment::default()) {
            Ok(Asked::Run(invocation)) => {
                let asked = launch(&invocation);
                Ok((asked.batch, asked.files))
            }
            Ok(Asked::Help(_)) => Err("help".to_owned()),
            Ok(Asked::Version) => Err("version".to_owned()),
            Err(error) => Err(String::from_utf8_lossy(&error.refusal.text()).into_owned()),
        }
    }

    /// The files of `words`.
    fn files(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    /// Verifies: REQ-ARG-16. Technique: partition -- no word, archives
    /// alone, each option by its letter and by its long name, the options
    /// that ask nothing alone, a path given in the word or the next, a
    /// file after `--`. Oracle:
    /// specification (File Roller's options, `src/fr-application.c:57-94`
    /// and `README_COMMANDLINE`, read as `getopt_long` reads them; the
    /// version GNU's `--version`; the tree has no fault, REQ-ARG-8).
    #[test]
    fn the_archive_manager_reads_file_roller_s_options_and_its_files() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
        assert_eq!(asked(&[]), Ok((None, Vec::new())));
        assert_eq!(
            asked(&["a.zip", "b.tar.gz"]),
            Ok((None, files(&["a.zip", "b.tar.gz"])))
        );
        // Each option that asks a batch, by its letter and by its name.
        let adding_to = Batch {
            add_to: Some(PathBuf::from("out.zip")),
            ..Batch::default()
        };
        for words in [
            ["-a", "out.zip", "notes.txt"],
            ["--add-to", "out.zip", "notes.txt"],
        ] {
            assert_eq!(
                asked(&words),
                Ok((Some(adding_to.clone()), files(&["notes.txt"]))),
                "{words:?}"
            );
        }
        assert_eq!(
            asked(&["notes.txt", "--add-to=out.zip"]),
            Ok((Some(adding_to), files(&["notes.txt"])))
        );
        for (letter, name, batch) in [
            (
                "-d",
                "--add",
                Batch {
                    add: true,
                    ..Batch::default()
                },
            ),
            (
                "-f",
                "--extract",
                Batch {
                    extract: true,
                    ..Batch::default()
                },
            ),
            (
                "-h",
                "--extract-here",
                Batch {
                    extract_here: true,
                    ..Batch::default()
                },
            ),
        ] {
            for word in [letter, name] {
                assert_eq!(
                    asked(&[word, "a.zip"]),
                    Ok((Some(batch.clone()), files(&["a.zip"]))),
                    "{word}"
                );
            }
        }
        assert_eq!(
            asked(&["-e", "/srv/out", "--force", "--notify", "a.zip"]),
            Ok((
                Some(Batch {
                    extract_to: Some(PathBuf::from("/srv/out")),
                    force: true,
                    notify: true,
                    ..Batch::default()
                }),
                files(&["a.zip"])
            ))
        );
        assert_eq!(
            asked(&["--add", "--default-dir=/srv/in", "a", "b"]),
            Ok((
                Some(Batch {
                    add: true,
                    default_dir: Some(PathBuf::from("/srv/in")),
                    ..Batch::default()
                }),
                files(&["a", "b"])
            ))
        );
        // What asks nothing alone.
        assert_eq!(
            asked(&["--force", "--notify", "--default-dir", "/srv", "a.zip"]),
            Ok((None, files(&["a.zip"])))
        );
        // A file whose name begins with a dash, after `--`.
        assert_eq!(asked(&["--", "-h"]), Ok((None, files(&["-h"]))));
    }

    /// Verifies: REQ-ARG-16. Technique: partition -- an unambiguous prefix
    /// and an ambiguous one, an option missing its argument, upstream's
    /// `-v`, the help and the version. Oracle: specification (`getopt_long`:
    /// a long option by any prefix that names it alone, a required argument
    /// in its word or the next; the version GNU's `--version` alone).
    #[test]
    fn a_prefix_names_one_option_and_every_other_word_is_refused_or_answered() {
        assert_eq!(
            asked(&["--extract-h", "a.zip"]),
            asked(&["--extract-here", "a.zip"])
        );
        assert_eq!(
            asked(&["--ext", "a.zip"]),
            Err(
                "option '--ext' is ambiguous; possibilities: '--extract-to' '--extract' \
                 '--extract-here'"
                    .to_owned()
            )
        );
        assert_eq!(
            asked(&["a.zip", "--add-to"]),
            Err("option '--add-to' requires an argument".to_owned())
        );
        assert_eq!(asked(&["-v"]), Err("invalid option -- 'v'".to_owned()));
        assert_eq!(asked(&["--help"]), Err("help".to_owned()));
        assert_eq!(asked(&["--version"]), Err("version".to_owned()));
    }

    /// Verifies: REQ-ARG-16. Technique: partition -- adding by a named
    /// archive, adding by an asked one, and extracting. Oracle:
    /// specification (File Roller's options: `--add-to` and `--add` add
    /// the files named, the others extract the archives named).
    #[test]
    fn a_batch_adds_where_it_names_an_archive_or_asks_one() {
        let named = Batch {
            add_to: Some(PathBuf::from("out.zip")),
            ..Batch::default()
        };
        let asking = Batch {
            add: true,
            ..Batch::default()
        };
        let extracting = Batch {
            extract: true,
            ..Batch::default()
        };
        assert!(named.adds());
        assert!(asking.adds());
        assert!(!extracting.adds());
    }
}

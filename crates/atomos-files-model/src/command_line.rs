// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! Files's command line, GNOME Files's (`src/nautilus-application.c`):
//! the locations to show, each a path or a URI, declared as its tree in
//! `atomos-arguments`' model (the owner, 2026-12-23, D-20261223-0659-4). Beside them it takes only `--help` and
//! GNU's `--version`, as every program of atomos.
//!
//! What the words ask is a [`Launch`] ([`launch`]): the locations named,
//! a plain value free of any toolkit, which the program hands to its one
//! instance to open, each in a window. The tree is what the program reads
//! by once the desktop's own application library takes the hand-over to
//! the first instance (`uiapplication1`); until then GLib reads it.

use std::ffi::OsString;

use atomos_arguments::{
    APP_SERVICE, Argument, Arity, Command, FAILURE, Invocation, Kind, Operand, Program, SUCCESS,
    USAGE,
};

/// Files's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What Files ends with: shown and closed, its settings not installed, or
/// its command line refused.
static EXITS: [&atomos_arguments::Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Shows each folder named in a window of its own, or the home folder where none \
                  is. A second start hands its folders to the first.",
    operands: &[Operand::new(
        Argument::new("LOCATION", Kind::Path),
        Arity::Any,
        "a folder to show: its path, or its URI",
    )],
    flags: &[&APP_SERVICE],
    exits: &EXITS,
    ..Command::named("atomos-files", "Access and organise files")
};

/// What a start of Files asks of it, free of any toolkit.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Launch {
    /// The locations named, each word as it was given -- a path or a URI,
    /// which the program makes a file of as GLib's
    /// `g_file_new_for_commandline_arg` does -- each opened in a window of
    /// its own. With none, the start is an activation, which opens the
    /// home folder.
    pub locations: Vec<OsString>,
}

/// What `invocation`, read by [`COMMAND_LINE`], asks: the locations it
/// names.
#[must_use]
pub fn launch(invocation: &Invocation) -> Launch {
    Launch {
        locations: invocation.operands.clone(),
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use atomos_arguments::{Asked, Environment, faults, read};

    use super::{COMMAND_LINE, launch};

    /// The locations `words` name, or why they are refused; the help and
    /// the version as their names.
    fn asked(words: &[&str]) -> Result<Vec<OsString>, String> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        match read(&COMMAND_LINE, &words, &Environment::default()) {
            Ok(Asked::Run(invocation)) => Ok(launch(&invocation).locations),
            Ok(Asked::Help(_)) => Err("help".to_owned()),
            Ok(Asked::Version) => Err("version".to_owned()),
            Err(error) => Err(String::from_utf8_lossy(&error.refusal.text()).into_owned()),
        }
    }

    /// The locations of `words`.
    fn locations(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    /// Verifies: REQ-ARG-16. Technique: partition -- no word, a path, a
    /// URI, several locations, a location beginning with a dash after
    /// `--`, an empty word, an option Files does not take, the help, the
    /// version and a prefix of it.
    /// Oracle: specification (GNOME Files's command line,
    /// `src/nautilus-application.c:875-908`: its locations paths or URIs,
    /// as `g_file_new_for_commandline_arg` reads them; the version GNU's
    /// `--version`; the tree has no fault, REQ-ARG-8).
    #[test]
    fn files_takes_its_locations_the_help_and_the_version() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
        assert_eq!(asked(&[]), Ok(Vec::new()));
        assert_eq!(asked(&["Documents"]), Ok(locations(&["Documents"])));
        assert_eq!(
            asked(&["file:///srv/shared", "/tmp", "sftp://host/data"]),
            Ok(locations(&[
                "file:///srv/shared",
                "/tmp",
                "sftp://host/data"
            ]))
        );
        assert_eq!(asked(&["--", "-notes"]), Ok(locations(&["-notes"])));
        assert_eq!(
            asked(&["--new-window", "/tmp"]),
            Err("unrecognized option '--new-window'".to_owned())
        );
        assert_eq!(asked(&["-v"]), Err("invalid option -- 'v'".to_owned()));
        assert_eq!(asked(&["/tmp", "--help"]), Err("help".to_owned()));
        assert_eq!(asked(&["--version"]), Err("version".to_owned()));
        assert_eq!(asked(&["--vers"]), Err("version".to_owned()));
        assert_eq!(
            asked(&[""]),
            Err("invalid argument '' for 'LOCATION': an empty path".to_owned())
        );
    }
}

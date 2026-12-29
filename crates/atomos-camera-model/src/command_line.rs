// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The Camera's command line, GNOME Camera's: the program alone, with
//! `--help` and `--version`, declared as its tree in `atomos-arguments`'
//! model (the owner, 2026-12-23, D-20261223-0659-4). Upstream's `-v` goes:
//! the version is GNU's `--version` in every program of atomos. The tree is
//! what the program will read its words by once the desktop's own
//! application library takes the hand-over to the one instance; until
//! then GLib reads them.

use atomos_arguments::{APP_SERVICE, Command, FAILURE, Program, SUCCESS, USAGE};

/// The Camera's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the Camera ends with: shown and closed, its settings not
/// installed, or its command line refused.
static EXITS: [&atomos_arguments::Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Shows the camera's picture, and takes pictures and videos of it. A second \
                  start shows the window of the first.",
    flags: &[&APP_SERVICE],
    exits: &EXITS,
    ..Command::named("atomos-camera", "Take pictures and videos")
};

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use atomos_arguments::{Asked, Environment, faults, read};

    use super::COMMAND_LINE;

    /// What `words` ask of the Camera, or why they are refused.
    fn asked(words: &[&str]) -> Result<Asked, String> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        read(&COMMAND_LINE, &words, &Environment::default())
            .map_err(|error| String::from_utf8_lossy(&error.refusal.text()).into_owned())
    }

    /// Verifies: REQ-ARG-16. Technique: partition -- no word, the help,
    /// the version, upstream's `-v`, an operand. Oracle: specification
    /// (GNOME Camera's command line, its version GNU's `--version`; the
    /// tree has no fault, REQ-ARG-8).
    #[test]
    fn the_camera_takes_no_word_but_the_help_and_the_version() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
        assert!(matches!(asked(&[]), Ok(Asked::Run(_))));
        assert!(matches!(asked(&["--help"]), Ok(Asked::Help(_))));
        assert!(matches!(asked(&["--version"]), Ok(Asked::Version)));
        assert_eq!(
            asked(&["-v"]).err().as_deref(),
            Some("invalid option -- 'v'")
        );
        assert_eq!(
            asked(&["picture.jpg"]).err().as_deref(),
            Some("extra operand 'picture.jpg'")
        );
    }
}
